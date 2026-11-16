# ISA Project – DNS-to-DoH Proxy

- Author: Tomáš Žluč (xzlucto00)

### Assignment
The goal was to create a proxy server, which accepts dns queries over TCP and UDP and decides, if they should be blocked, resolved locally or forwarder to upstream using DoH.

### Building and running program
Makefile includes for cases:
`make NixDevShellName` prints out the name of nix dev shell - `c`
`make` compiles the entire project into root directory as `isa-dnsproxy` executable
`make test` executes automated tests. More about these in the section TESTS
`make clean` then removes the program build from root directory

The program itself is then executed as `./isa-dnsproxy -u DOH_URL [-p PORT] [-a ADDRESSES] [-z ZONEFILES] [-b BLOCKLIST...] [-w TIMEOUT] [-h | --help]` 
where:
    `-u` is a required DoH resolver address
    `-p` specify port where TCP and UDP are listening (default - 53)
    `-a` is an Ip address to listen on
    `-z` is one or multiple zonefiles for local DNS resolution
    `-b` is one or multiple .txt files with blocked domain names
    `-w` specifies a timeout value in ms, for scanning ports. If no value is provided, default timeout is 1000ms
    `--insecure` disables TLS certificate verification
    `--help | -h` prints program usecase on stdout

### Implementation
The project is implemented in C. It uses ***libcurl*** library for HTTPS communications, TLS handeling and asynchronouse handling of multiple HTTP requests.

The main modules are:

- `main.c` - initialites and ends application, main event loop, responsible for comunication between other components
- `args.c` - parses arguments provided from stdin
- `server.c` - manages TCP and UDP sockets
- `dns.c` - parses and validates incoming DNS messages and creates responses
- `doh.c` - communicates asynchronously with upstream
- `zones.c` - loads and manages local DNS zones
- `blocklists.c` - loads and searches blocklists

### Program flow
The program is implemented as a decision pipeline.

#### 1) Argument parsing
Program first checks each provided argument, makes sure upstream url was provided, validates them and checks any edgecases.

If `-h | --help` was used, program displays usage guide and terminates.

#### 2) Initialization
Before any DNS processing can occure, the program first initializes internal blocklist and zone databases from provided files. If any error occures while preparing the databases, program terminates with error.

After databases are initialized, DoH client is initialized with provided URL and TCP/UDP server is created, binding the provided address with provided port.

Once all of this is done, server is prepared to start receiving DNS messages.

#### 3) DNS message processing
The proxy accepts standard dns messages over TCP and UDP.

For UDP, one datagram represents one DNS message. For TCP, the message uses standard two byte length prefix. Multiple consecutive messages can be handled on the same connection.

Every message is parsed and then DNS headers, question section and other resource records are validated.

If A message is shorter than the DNS header or it is a DNS response, it is **Dropped**. If the query has an error or uses unsupported record types, it is flagged as **Invalid**. If the message passes the validation, it is falgged as **Valid** and processed further.

#### 4) Query resolution
The DNS resolution follows a fixed order. Application first checks, if the request belongs to any local dns zone. If it does, it is resolved locally (more in section 5).

If the domain name doesn´t belong to any local zone, the resolver then checks, if it is listed in any blocklist. If it is, the query is not resolved (more in section 5).

Finally, if the domain name isn´t local or blocked, it is forwarded to the upstream.

#### 5) Local resolution and blocklists
The proxy supports only the required record types - **A, AAAA, SOA, NS, CNAME and MX.** Every other valid, but unsuported record type is skipped, but their names are perserved. In local resolution, the resolver searches zones database for the closest match. It support case insensitive domain comparison and follows CNAME aliases up to 8 hops.

In local queries, it recognizes nonexistent domains (NXDOMAIN) and existing domains without the requested record type (NOERROR). Negative responses include the zone's SOA record in the authority section. All local zone responses are authoritative.

Blocked queries receive an NXDOMAIN response.

#### 6) DNS over HTTPS forwarding
Queries that are not resolver locally or blocked are forwarded to upstream using DNS over HTTPS using HTTP POST requests. Each request contains `content-type: application/dns-message` and `Accept: application/dns-message`

The message is sent as a binary request body. Before forwarding, the DNS message ID is set to zero and the original cliet ID is stored separatelly. Uppon receiving response, the original ID is restored.

Each upstream request has its own libcurl handle and response buffer. Requests are managed by a shared libcurl multi handle, allowing multiple requests to be active simultanously.

HTTP redirects are disabled and only succesfull HTTP responses (with code 2xx) are accepted. TLS certificate and hostname verifications are enabled and can be isabled using `--insecure`.

Received response from upstream is validated, if the DNS header is valid, if the response represents a response to query, if only one question is present and if it matches the origial request.

If the upstream request fails, times out or returns an invalid response, the client receives `SERVFAIL`.

The DoH functionality was tested on https://cloudflare-dns.com/dns-query

#### 7) DNS response
For messages forwarded to upstream, the response is forwarded from upstream back, for localy resolved messages, the response is constructed. 

Constructed response contains the original query ID and question. The QR flag is set, the recursion available flag is enabled, and the appropriate response code is included. The recursion desired and checking disabled flags are copied from the original request. The authoritative answer flag is set for local zone responses.

UDP responses has message size limits. If the original query doesn´t contain EDNS opt record, the response size is limited to 512. If it does, the size is clamped between 512 and 1232 bytes. If the response exceeds the allowed size, it is truncated. TCP responses are not lmited by size.

#### 8) Concurency
The main server uses polling to monitor the UDP sockets, TCP listening sockets and connected TCP clients. This design prevents slow upstream connection from blocking other incoming messages. The implementation limits the number of outstanding DoH requests to 64. This prevents an unlimited number of pending requests from consuming resources. TCP clients are managed independently. Each connection maintains its own buffers, for the two-byte length prefix, the DNS message and the response.

#### 9) Output and cleanup
The program uses `stdout` for DNS query logging and `stderr` for errors and diagnostic information.

Each processed message is labeled as one of the following options:

- `local` – answered using a local DNS zone
- `blocked` – matched a blocklist entry
- `forwarded` – forwarded to the upstream resolver or failed during forwarding
- `invalid` – rejected during DNS validation
- `dropped` – intentionally discarded without sending a response

The log contains the timestamp, client address, queried domain, query type, verdict and response code.

On termination, program frees all allocated resources, closes sockets, terminates zone database, blocklist database and DoH client.


### Verification and Test Evidence
Testing is performed using the automated tests provided with the project. The tests are executed using: `make test`

**IMPORTANT** - make test does NOT run the proxy server. In order for the tests to pass, the proxy server **MUST** already be running in a separate terminal

The tests covers correct behavior and error handling. It includes tests for DNS message parsing, response construction, EDNS handling, local zones, blocklists and query forwarding. 

### Limitations
The implemented solutions covers all the compulsory requirements.
The implementation does NOT contain suggested expansions, such as:
- DNS-over-TLS or other upstream transports
- DNS caching
- Runtime reloading of zone or blocklist files

The only supported zone records are **A, AAAA, SOA, NS, CNAME and MX.**. Any other recognized record is skipped.

### References 
Sources available in moodle
RFC 1034: Domain Names - Concepts and Facilities
RFC 1035: Domain Names - Implementation and Specification
RFC 2181: Clarifications to the DNS Specification
RFC 6891: Extension Mechanisms for DNS (EDNS(0))
RFC 8484: DNS Queries over HTTPS (DoH)
libcurl documentation

### Ai usage
The project was developed with AI assistance, used for following tasks:
- Help with debugging and solving problems with implementation
- Ensuring compliance with assignment
- Checking the exact naming of files and exact output for stdout
- Solving problems with testing environment
- Implementation of automated testing and specific tests (not the ideas behind them)
- Proof reading of documentation
- Generating makefile

Ai was NOT used to:
- Overal architecture decision
- Generate any part of the final core implementation code (any generated code was refactored or rewriten, NOT copy pasted)
- Coming up with specific tests (only their implementation)
- Writing documentation