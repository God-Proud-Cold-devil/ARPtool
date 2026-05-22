#include "arp.h"
#include <cstdio>
#include <cstring>

const unsigned short ARPProtocol::HTYPE_ETHERNET = 1;
const unsigned short ARPProtocol::PTYPE_IP = 0x0800;
const unsigned short ARPProtocol::OP_ARP_REQUEST = 1;
const unsigned short ARPProtocol::OP_ARP_REPLY = 2;
const unsigned short ARPProtocol::OP_ARP_RARP_REQUEST = 3;
const unsigned short ARPProtocol::OP_ARP_RARP_REPLY = 4;

void ARPProtocol::buildArpPacket(unsigned char* buffer, unsigned short opcode,
                                 const unsigned char* src_mac, const unsigned char* src_ip,
                                 const unsigned char* dst_mac, const unsigned char* dst_ip) {
    ArpHeader* arp = reinterpret_cast<ArpHeader*>(buffer);

    arp->hardware_type = HTYPE_ETHERNET;
    arp->protocol_type = PTYPE_IP;
    arp->hardware_size = 6;
    arp->protocol_size = 4;
    arp->opcode = opcode;

    memcpy(arp->sender_mac, src_mac, 6);
    memcpy(arp->sender_ip, src_ip, 4);
    memcpy(arp->target_mac, dst_mac, 6);
    memcpy(arp->target_ip, dst_ip, 4);
}

bool ARPProtocol::parseArpPacket(const unsigned char* buffer, int length,
                                 ArpHeader& header, EthernetHeader& ethHeader) {
    if (length < static_cast<int>(sizeof(EthernetHeader) + sizeof(ArpHeader))) {
        return false;
    }

    memcpy(&ethHeader, buffer, sizeof(EthernetHeader));
    memcpy(&header, buffer + sizeof(EthernetHeader), sizeof(ArpHeader));

    if (ethHeader.eth_type != PTYPE_IP) {
        return false;
    }

    return true;
}

void ARPProtocol::printArpHeader(const ArpHeader& header) {
    char sender_mac_str[18], sender_ip_str[16];
    char target_mac_str[18], target_ip_str[16];

    macToString(header.sender_mac, sender_mac_str);
    ipToString(header.sender_ip, sender_ip_str);
    macToString(header.target_mac, target_mac_str);
    ipToString(header.target_ip, target_ip_str);

    printf("[ARP] Opcode: %d | Sender: %s (%s) -> Target: %s (%s)\n",
           header.opcode, sender_mac_str, sender_ip_str,
           target_mac_str, target_ip_str);
}

void ARPProtocol::macToString(const unsigned char* mac, char* str) {
    sprintf(str, "%02X:%02X:%02X:%02X:%02X:%02X",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void ARPProtocol::ipToString(const unsigned char* ip, char* str) {
    sprintf(str, "%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]);
}

void ARPProtocol::stringToMac(const char* str, unsigned char* mac) {
    sscanf(str, "%02X:%02X:%02X:%02X:%02X:%02X",
           &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]);
}

void ARPProtocol::stringToIp(const char* str, unsigned char* ip) {
    sscanf(str, "%d.%d.%d.%d", &ip[0], &ip[1], &ip[2], &ip[3]);
}