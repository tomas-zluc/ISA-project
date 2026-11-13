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

    else{
        name_len--;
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
static uint16_t build_response_flags(const dns_message *message, uint8_t rcode, int authoritative)
{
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

dns_parse_result dns_parse_message(const uint8_t *packet, size_t packet_len, dns_message *message){
    
    dns_parse_result result;

    result.status = DNS_PARSE_INVALID;
    result.rcode = DNS_RCODE_FORMERR;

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
    
    if (offset + 4 > packet_len){
        dns_free_message(message);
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
        if (skip_resource_record(
                packet,
                packet_len,
                &offset,
                0,
                message,
                &opt_count) != 0)
        {
            result.rcode = DNS_RCODE_FORMERR;
            return result;
        }
    }

    //Authority section
    for (uint16_t i = 0; i < message->header.nscount; i++)
    {
        if (skip_resource_record(
                packet,
                packet_len,
                &offset,
                0,
                message,
                &opt_count) != 0)
        {
            result.rcode = DNS_RCODE_FORMERR;
            return result;
        }
    }

    //Additional section
    for (uint16_t i = 0; i < message->header.arcount; i++)
    {
        if (skip_resource_record(
                packet,
                packet_len,
                &offset,
                1,
                message,
                &opt_count) != 0)
        {
            result.rcode = DNS_RCODE_FORMERR;
            return result;
        }
    }


    //Supoort only QCLASS IN
    if (message->question.qclass != DNS_CLASS_IN){
        result.rcode = DNS_RCODE_NOTIMP;
        return result;
    }

    // AXFR a IXFR not supported

    if (message->question.qtype == DNS_TYPE_AXFR || message->question.qtype == DNS_TYPE_IXFR){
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
    size_t *response_len,
    const uint8_t *query,
    size_t query_len,
    const dns_message *message,
    uint8_t rcode,
    int authoritative
){
    if (response == NULL || response_len == NULL || query == NULL || message == NULL)
    {
        return -1;
    }

    size_t offset = 0;

    // Id
    write_uint16(response + offset, message->header.id);
    offset += 2;

    // Flags
    uint16_t flags = build_response_flags(
        message,
        rcode,
        authoritative
    );

    write_uint16(response + offset, flags);
    offset += 2;

    //Qd count
    uint16_t qdcount = message->question_parsed ? 1 : 0;

    write_uint16(response + offset, qdcount);
    offset += 2;

    // ANCOUNT and NSCOUNT
    write_uint16(response + offset, 0);
    offset += 2;

    write_uint16(response + offset, 0);
    offset += 2;

    // ARCOUNT
    uint16_t arcount = message->opt_present ? 1 : 0;

    write_uint16(response + offset, arcount);
    offset += 2;

    // Question copy
    if (message->question_parsed)
    {
        size_t question_start = message->question.wire_offset;
        size_t question_length = message->question.wire_length;

        if (question_start > query_len || question_length > query_len - question_start){
            return -1;
        }

        memcpy(response + offset, query + question_start, question_length);

        offset += question_length;
    }

    // OPT record
    if (message->opt_present)
    {
        //NAME = root
        response[offset++] = 0x00;

        //TYPE = OPT
        write_uint16(response + offset, DNS_TYPE_OPT);
        offset += 2;

        // UDP payload size (at leaset 1232)
        write_uint16(response + offset, 1232);
        offset += 2;

        //TTL, extended RCODE, EDNS Version, Flags
        response[offset++] = 0x00;
        response[offset++] = 0x00;
        response[offset++] = 0x00;
        response[offset++] = 0x00;

        // RDLENGTH = 0
        write_uint16(response + offset, 0);
        offset += 2;
    }

    *response_len = offset;

    return 0;
}