#include "dns.h"
#include <stdlib.h>
#include <string.h>

//helper function to merge 2 8bit values to a 16bit one
static uint16_t read_uint16(const uint8_t *data){
    return ((uint16_t)data[0] << 8) | data[1];
}

//helper function to write a 16bit value as two 8bit ones
static void write_uint16(uint8_t *data, uint16_t value){
    data[0] = (uint8_t)(value >> 8);
    data[1] = (uint8_t)(value & 0xFF);
}

//helper function to write a 32bit value as four 8bit ones
static void write_uint32(uint8_t *data, uint32_t value){
    data[0] = (uint8_t)(value >> 24);
    data[1] = (uint8_t)(value >> 16);
    data[2] = (uint8_t)(value >> 8);
    data[3] = (uint8_t)(value & 0xFF);
}

//Helper function to parse domain name to a string
static char *parse_qname(const uint8_t *packet, size_t packet_len, size_t *offset){
    char *name = malloc(256);

    if (name == NULL){
        return NULL;
    }

    size_t name_len = 0;
    size_t wire_len = 0;
    size_t pos = *offset;

    while (1){
        if (pos >= packet_len){
            free(name);
            return NULL;
        }

        uint8_t label_len = packet[pos++];
        wire_len++;

        if (label_len == 0){
            break;
        }

        //64–255 not allowed
        if (label_len >= 64){
            free(name);
            return NULL;
        }

        if (pos + label_len > packet_len){
            free(name);
            return NULL;
        }

        if (wire_len + label_len > 255){
            free(name);
            return NULL;
        }

        if (name_len + label_len + 1 >= 256){
            free(name);
            return NULL;
        }

        memcpy(name + name_len, packet + pos, label_len);

        name_len += label_len;
        pos += label_len;
        wire_len += label_len;

        name[name_len++] = '.';
    }

    if (name_len == 0){
        name[name_len++] = '.';
    }

    name[name_len] = '\0';
    *offset = pos;
    return name;
}

// Helper function to compression pointers
static int skip_dns_name(const uint8_t *packet, size_t packet_len, size_t *offset, int *is_root){
    size_t pos = *offset;
    int jumped = 0;
    int root = 0;

    while (1){
        if (pos >= packet_len){
            return -1;
        }

        uint8_t label_len = packet[pos];

        // compression pointer starts with 11
        if ((label_len & 0xC0) == 0xC0){
            if (pos + 1 >= packet_len){
                return -1;
            }

            if (!jumped){
                *offset = pos + 2;
            }

            jumped = 1;
            break;
        }

        //64–191 - reserved values
        
        if (label_len & 0xC0){
            return -1;
        }

        pos++;

        if (label_len == 0){
            root = 1;
            if (!jumped){
                *offset = pos;
            }

            break;
        }

        if (pos + label_len > packet_len){
            return -1;
        }

        pos += label_len;

        if (!jumped){
            *offset = pos;
        }
    }

    if (is_root != NULL){
        *is_root = root;
    }
    return 0;
}

static int skip_resource_record(
    const uint8_t *packet,
    size_t packet_len,
    size_t *offset,
    int additional_section,
    dns_message *message,
    int *opt_count
){
    int is_root = 0;

    //Name
    if (skip_dns_name(packet, packet_len, offset, &is_root) != 0){
        return -1;
    }
    
    //TYPE + CLASS + TTL + RDLENGTH = 10 bytes
    if (*offset + 10 > packet_len){
        return -1;
    }

    uint16_t type = read_uint16(packet + *offset);
    uint16_t class_value = read_uint16(packet + *offset + 2);
    uint16_t rdlength = read_uint16(packet + *offset + 8);

    *offset += 10;

    //RDATA check
    if (*offset + rdlength > packet_len){
        return -1;
    }

    //OPT record
    if (type == DNS_TYPE_OPT){
        (*opt_count)++;

        //Ensure only one OPT
        if (*opt_count > 1){
            return -1;
        }
        
        //OPT must me in "additionl" section and its name must be root
        if (!additional_section || !is_root){
            return -1;
        }
        message->opt_present = 1;
        message->udp_payload_size = class_value;
    }

    *offset += rdlength;

    return 0;
}

//Helper function for taking and setting aproperiate flags from request to response
static uint16_t build_response_flags(const dns_message *message, uint8_t rcode, int authoritative){
    uint16_t query_flags = message->header.flags;
    uint16_t flags = 0;

    // QR = 1
    flags |= DNS_FLAG_QR;

    // OPCODE from request
    flags |= query_flags & 0x7800;

    // RD from request
    flags |= query_flags & DNS_FLAG_RD;

    // RA = 1
    flags |= DNS_FLAG_RA;

    // AA = 1 for local authoritative 
    if (authoritative){
        flags |= 0x0400;
    }
    
    // CD from request
    flags |= query_flags & DNS_FLAG_CD;

    // RCODE
    flags |= (rcode & 0x0F);

    return flags;
}

//Helper function to parse string into dns wire format
static int write_dns_name(uint8_t *buffer, size_t capacity, size_t *offset, const char *name){
    if (buffer == NULL || offset == NULL || name == NULL){
        return -1;
    }

    size_t name_len = strlen(name);

    //Root domain
    if (name_len == 1 && name[0] == '.'){
        if (*offset >= capacity){
            return -1;
        }
        buffer[(*offset)++] = 0x00;
        return 0;
    }

    if (name_len == 0){
        return -1;
    }

    size_t pos = 0;
    size_t wire_len = 1;

    while (pos < name_len){
        size_t label_start = pos;

        //Find current label end
        while (pos < name_len && name[pos] != '.'){
            pos++;
        }

        size_t label_len = pos - label_start;

        //Labels can´t be empty, or over 63 bytes
        if (label_len == 0 || label_len > 63){
            return -1;
        }

        wire_len += label_len + 1;

        //Full dns name max 256 bytes
        if (wire_len > 255){
            return -1;
        }

        if (*offset > capacity || label_len + 1 > capacity - *offset){
            return -1;
        }

        buffer[(*offset)++] = (uint8_t)label_len;
        memcpy(buffer + *offset, name + label_start, label_len);
        *offset += label_len;

        if (pos < name_len){
            pos++;
        }

        if (pos == name_len){
            break;
        }
    }


    if (*offset >= capacity){
        return -1;
    }

    buffer[(*offset)++] = 0x00;
    return 0;
}

//Helper function which serializes DNS record into a buffer
int write_resource_record(uint8_t *buffer, size_t capacity, size_t *offset, const dns_rr *record){
    if (buffer == NULL ||
        offset == NULL ||
        record == NULL ||
        record->name == NULL ||
        (record->rdlength > 0 && record->rdata == NULL)){
        return -1;
    }

    // Name
    if (write_dns_name(buffer, capacity, offset, record->name) != 0){
        return -1;
    }

    // TYPE + CLASS + TTL + RDLENGTH
    if (*offset > capacity || capacity - *offset < 10){
        return -1;
    }

    // Type
    write_uint16(buffer + *offset, record->type);
    *offset += 2;

    // Class
    write_uint16(buffer + *offset, record->class);
    *offset += 2;

    // TTL
    write_uint32(buffer + *offset, record->ttl);
    *offset += 4;

    // RDLENGTH
    write_uint16(buffer + *offset, record->rdlength);
    *offset += 2;

    // Rdata
    if (*offset > capacity || record->rdlength > capacity - *offset){
        return -1;
    }

    if (record->rdlength > 0){
        memcpy(buffer + *offset, record->rdata, record->rdlength);
        *offset += record->rdlength;
    }

    return 0;
}

//Helper function which returns upd size limit
static size_t get_udp_limit(const dns_message *message){
    if (!message->opt_present)
        return 512;

    size_t limit = message->udp_payload_size;

    if (limit < 512)
        limit = 512;

    if (limit > 1232)
        limit = 1232;

    return limit;
}

// Compares DNS names case-insensitively (ASCII letters only).
static int dns_name_equal(const char *a, const char *b)
{
    if (a == NULL || b == NULL){
        return 0;
    }

    while (*a && *b){
        unsigned char ca = (unsigned char)*a;
        unsigned char cb = (unsigned char)*b;

        if (ca >= 'A' && ca <= 'Z'){
            ca += 'a' - 'A';
        }

        if (cb >= 'A' && cb <= 'Z'){
            cb += 'a' - 'A';
        }

        if (ca != cb){
            return 0;
        }

        a++;
        b++;
    }

    return *a == '\0' && *b == '\0';
}

dns_parse_result dns_parse_message(const uint8_t *packet, size_t packet_len, dns_message *message){
    
    dns_parse_result result;

    result.status = DNS_PARSE_INVALID;
    result.rcode = DNS_RCODE_FORMERR;

    if (message == NULL || packet == NULL) {
        return result;
    }

    memset(message, 0, sizeof(*message));

    //Check if message has at least 12 bytes
    if (packet_len < DNS_HEADER_SIZE){
        result.status = DNS_PARSE_DROPPED;
        return result;
    }

    //DNS header read
    message->header.id = read_uint16(packet);
    message->header.flags = read_uint16(packet + 2);

    message->header.qdcount = read_uint16(packet + 4);
    message->header.ancount = read_uint16(packet + 6);
    message->header.nscount = read_uint16(packet + 8);
    message->header.arcount = read_uint16(packet + 10);

    //Discard response messages
    if (message->header.flags & DNS_FLAG_QR){
        result.status = DNS_PARSE_DROPPED;
        return result;
    }

    //Only suporte opcode = query
    uint16_t opcode = (message->header.flags >> 11) & 0x0F;

    if (opcode != DNS_OPCODE_QUERY){
        result.rcode = DNS_RCODE_NOTIMP;
        return result;
    }

    //Only suport single question messages
    if (message->header.qdcount != 1){
        result.rcode = DNS_RCODE_FORMERR;
        return result;
    }

    //Question parse
    size_t offset = DNS_HEADER_SIZE;
    message->question.wire_offset = offset;
    message->question.qname = parse_qname(packet, packet_len, &offset);

    if (message->question.qname == NULL){
        result.rcode = DNS_RCODE_FORMERR;
        return result;
    }

    //Ensure there is enough space for QTYPE and QCLASS
    
    if (offset + 4 > packet_len) {
        free(message->question.qname);
        message->question.qname = NULL;

        result.rcode = DNS_RCODE_FORMERR;
        return result;
    }

    message->question.qtype = read_uint16(packet + offset);
    offset += 2;

    message->question.qclass = read_uint16(packet + offset);
    offset += 2;

    message->question.wire_length = offset - message->question.wire_offset;

    message->question_parsed = 1;

    int opt_count = 0;

    //Answer section
    for (uint16_t i = 0; i < message->header.ancount; i++)
    {
        if (skip_resource_record(packet, packet_len, &offset, 0, message, &opt_count) != 0){
            message->opt_present = 0;
            message->udp_payload_size = 0;

            result.rcode = DNS_RCODE_FORMERR;
            return result;
        }
    }

    //Authority section
    for (uint16_t i = 0; i < message->header.nscount; i++)
    {
        if (skip_resource_record(packet, packet_len, &offset, 0, message, &opt_count) != 0){
            message->opt_present = 0;
            message->udp_payload_size = 0;

            result.rcode = DNS_RCODE_FORMERR;
            return result;
        }
    }

    //Additional section
    for (uint16_t i = 0; i < message->header.arcount; i++)
    {
        if (skip_resource_record(packet, packet_len, &offset, 1, message, &opt_count) != 0){
            message->opt_present = 0;
            message->udp_payload_size = 0;

            result.rcode = DNS_RCODE_FORMERR;
            return result;
        }
    }


    //Supoort only QCLASS IN
    if (message->question.qclass != DNS_CLASS_IN) {
        result.rcode = DNS_RCODE_NOTIMP;
        return result;
    }

    // AXFR a IXFR not supported

    if (message->question.qtype == DNS_TYPE_AXFR ||
        message->question.qtype == DNS_TYPE_IXFR) {
        result.rcode = DNS_RCODE_REFUSED;
        return result;
    }

    result.status = DNS_PARSE_VALID;
    result.rcode = DNS_RCODE_NOERROR;

    return result;
}

//Frees allocated memory
void dns_free_message(dns_message *message){
    if (message == NULL){
        return;
    }

    free(message->question.qname);
    memset(message, 0, sizeof(*message));
}

int dns_build_response(
    uint8_t *response,
    size_t response_capacity,
    size_t *response_len,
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
    if (response == NULL || response_len == NULL || query == NULL || message == NULL){
        return -1;
    }

    if (response_capacity < DNS_HEADER_SIZE) {
        return -1;
    }

    if (answer_count > UINT16_MAX || authority_count > UINT16_MAX){
        return -1;
    }

    if ((answer_count > 0 && answers == NULL) || (authority_count > 0 && authority == NULL)){
        return -1;
    }

    size_t offset = 0;

    //DNS Header
    // ID
    write_uint16(response + offset, message->header.id);
    offset += 2;

    // FLAGS
    uint16_t flags = build_response_flags(message, rcode, authoritative);

    write_uint16(response + offset, flags);
    offset += 2;

    // QDCOUNT
    uint16_t qdcount = message->question_parsed ? 1 : 0;

    write_uint16(response + offset, qdcount);
    offset += 2;

    // ANCOUNT
    write_uint16(response + offset, (uint16_t)answer_count);
    offset += 2;

    // NSCOUNT
    write_uint16(response + offset, (uint16_t)authority_count);
    offset += 2;

    // ARCOUNT
    uint16_t arcount = message->opt_present ? 1 : 0;

    write_uint16(response + offset, arcount);
    offset += 2;

    // Question
    if (message->question_parsed){
        size_t question_start = message->question.wire_offset;
        size_t question_length = message->question.wire_length;

        if (question_start > query_len || question_length > query_len - question_start){
            return -1;
        }

        if (offset > response_capacity || question_length > response_capacity - offset){
            return -1;
        }

        memcpy(response + offset, query + question_start, question_length);

        offset += question_length;
    }


    //Answer

    for (size_t i = 0; i < answer_count; i++){
        if (write_resource_record(response, response_capacity, &offset, &answers[i]) != 0){
            return -1;
        }
    }


    //Authority

    for (size_t i = 0; i < authority_count; i++){
        if (write_resource_record(response, response_capacity, &offset, &authority[i]) != 0){
            return -1;
        }
    }


    // OPt
    if (message->opt_present){
        if (offset > response_capacity || response_capacity - offset < 11){
            return -1;
        }

        // NAME = root
        response[offset++] = 0x00;

        // TYPE = OPT
        write_uint16(response + offset, DNS_TYPE_OPT);
        offset += 2;

        // UDP payload size = 1232
        write_uint16(response + offset, 1232);
        offset += 2;

        // TTL = 0
        write_uint32(response + offset, 0);
        offset += 4;

        // RDLENGTH = 0
        write_uint16(response + offset, 0);
        offset += 2;
    }

    *response_len = offset;

    return 0;
}

int dns_truncate_response(
    uint8_t *response,
    size_t response_capacity,
    size_t *response_len,
    const dns_message *message,
    const uint8_t *query,
    size_t query_len
){
    if (response == NULL || response_len == NULL || message == NULL || query == NULL){
        return -1;
    }

    size_t udp_limit = get_udp_limit(message);

    // If size ok, return
    if (*response_len <= udp_limit){
        return 0;
    }

    size_t offset = 0;

    if (response_capacity < DNS_HEADER_SIZE){
        return -1;
    }

    //ID
    write_uint16(response + offset, message->header.id);
    offset += 2;

    // FLAGS
    uint16_t flags = read_uint16(response + 2);
    flags |= DNS_FLAG_TC;

    write_uint16(response + offset, flags);
    offset += 2;

    //QDCOUNT
    uint16_t qdcount = message->question_parsed ? 1 : 0;

    write_uint16(response + offset, qdcount);
    offset += 2;

    //ANCOUNT = 0, NSCOUNT = 0
    write_uint16(response + offset, 0);
    offset += 2;

    write_uint16(response + offset, 0);
    offset += 2;

    //ARCOUNT
    uint16_t arcount = message->opt_present ? 1 : 0;

    write_uint16(response + offset, arcount);
    offset += 2;

    // QUESTION
    if (message->question_parsed){
        size_t question_start = message->question.wire_offset;
        size_t question_length = message->question.wire_length;

        if (question_start > query_len || question_length > query_len - question_start){
            return -1;
        }

        if (question_length > response_capacity - offset){
            return -1;
        }

        if (offset + question_length > udp_limit){
            return -1;
        }

        memcpy(response + offset, query + question_start, question_length);

        offset += question_length;
    }

    // OPT
    if (message->opt_present){
        if (response_capacity - offset < 11 || offset + 11 > udp_limit){
            return -1;
        }

        response[offset++] = 0x00;

        write_uint16(response + offset, DNS_TYPE_OPT);
        offset += 2;

        write_uint16(response + offset, 1232);
        offset += 2;

        write_uint32(response + offset, 0);
        offset += 4;

        write_uint16(response + offset, 0);
        offset += 2;
    }

    *response_len = offset;

    return 1;
}

int dns_validate_upstream_response(const uint8_t *response, size_t response_len, const dns_message *message){
    // Basic argument and length validation
    if (response == NULL || message == NULL){
        return 0;
    }

    if (response_len < DNS_HEADER_SIZE || response_len > 65535){
        return 0;
    }

    if (!message->question_parsed || message->question.qname == NULL){
        return 0;
    }

    // Read DNS header
    uint16_t flags = read_uint16(response + 2);
    uint16_t qdcount = read_uint16(response + 4);

    // Response flag must be set
    if (!(flags & DNS_FLAG_QR)){
        return 0;
    }

    // Only QUERY opcode is supported
    uint16_t opcode = (flags >> 11) & 0x0F;

    if (opcode != DNS_OPCODE_QUERY){
        return 0;
    }

    // Exactly one question is required
    if (qdcount != 1){
        return 0;
    }

    // Parse response question
    size_t offset = DNS_HEADER_SIZE;
    char *response_qname = parse_qname(response, response_len, &offset);

    if (response_qname == NULL){
        return 0;
    }

    // Ensure QTYPE and QCLASS are present
    if (offset + 4 > response_len){
        free(response_qname);
        return 0;
    }

    uint16_t response_qtype = read_uint16(response + offset);
    uint16_t response_qclass = read_uint16(response + offset + 2);

    // Compare question with original query
    int valid = dns_name_equal(response_qname, message->question.qname) &&
        response_qtype == message->question.qtype &&
        response_qclass == message->question.qclass;

    free(response_qname);

    return valid;
}