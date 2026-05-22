#pragma once

#define ARP_HDR_SIZE 8
#define ARP_REQ_SIZE 28
#define ARP_REPLY_SIZE 28

#pragma pack(push, 1)
typedef struct ArpHeader {
    unsigned short hardware_type;
    unsigned short protocol_type;
    unsigned char hardware_size;
    unsigned char protocol_size;
    unsigned short opcode;
    unsigned char sender_mac[6];
    unsigned char sender_ip[4];
    unsigned char target_mac[6];
    unsigned char target_ip[4];
} ArpHeader;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct EthernetHeader {
    unsigned char dest_mac[6];
    unsigned char src_mac[6];
    unsigned short eth_type;
} EthernetHeader;
#pragma pack(pop)

class ARPProtocol {
public:
    static const unsigned short HTYPE_ETHERNET;
    static const unsigned short PTYPE_IP;
    static const unsigned short OP_ARP_REQUEST;
    static const unsigned short OP_ARP_REPLY;
    static const unsigned short OP_ARP_RARP_REQUEST;
    static const unsigned short OP_ARP_RARP_REPLY;

    static void buildArpPacket(unsigned char* buffer, unsigned short opcode,
                                const unsigned char* src_mac, const unsigned char* src_ip,
                                const unsigned char* dst_mac, const unsigned char* dst_ip);
    static bool parseArpPacket(const unsigned char* buffer, int length,
                               ArpHeader& header, EthernetHeader& ethHeader);
    static void printArpHeader(const ArpHeader& header);
    static void macToString(const unsigned char* mac, char* str);
    static void ipToString(const unsigned char* ip, char* str);
    static void stringToMac(const char* str, unsigned char* mac);
    static void stringToIp(const char* str, unsigned char* ip);
};