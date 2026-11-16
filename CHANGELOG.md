# CHANGELOG

## Implemented functionality

* DNS proxy supporting both UDP and TCP
* DNS-over-HTTPS (DoH) forwarding:
  * RFC 8484 compatible HTTP POST requests
  * DNS message ID handling and restoration
  * HTTP response validation
  * Configurable request timeout
  * TLS certificate verification
* Local DNS zones:
  * Support for `SOA`, `NS`, `A`, `AAAA`, `CNAME` and `MX` records
  * Most specific matching zone selection
  * Case-insensitive domain name matching
  * CNAME chain resolution with an eight-hop limit
  * Authoritative responses and negative responses with SOA records
* Domain blocklist:
  * Support for common blocklist formats, including hosts-style entries
  * Domain name validation and normalization
  * Case-insensitive matching
  * Blocking of subdomains using DNS label boundaries
  * `NXDOMAIN` responses for blocked domains
* DNS message handling:
  * DNS query parsing and validation
  * DNS response construction
  * EDNS support
  * UDP response size handling and truncation
  * TCP responses without UDP size restrictions
* Concurrent request processing:
  * Event-driven server using `poll()`
  * Asynchronous DoH requests using libcurl multi interface
  * Support for multiple outstanding requests
* Configurable command-line options:
  * DoH resolver URL
  * Listening address and port
  * Zone and blocklist files
  * Request timeout
  * Optional disabling of TLS verification
* Automated tests covering DNS parsing, EDNS, local zones, blocklists and DoH forwarding

## Known limitations

* **No DNS response caching**
  * Repeated queries are forwarded to the upstream resolver again.

* **No runtime configuration reloading**
  * Zone files and blocklists are loaded only during startup.

* **Limited zone file support**
  * Wildcard records and `$INCLUDE` directives are not supported.

* **Limited resource record support**
  * Only `SOA`, `NS`, `A`, `AAAA`, `CNAME` and `MX` records are used for local resolution.
  * Other registered record types are skipped.