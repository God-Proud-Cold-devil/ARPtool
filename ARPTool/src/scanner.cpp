#include "scanner.h"
#include "arp.h"
#include <cstdio>
#include <cstring>
#include <chrono>
#include <thread>

#ifdef _WIN32
    #include <winsock2.h>
    #include <iphlpapi.h>
    #pragma comment(lib, "iphlpapi.lib")
    #pragma comment(lib, "ws2_32.lib")
    #define BROADCAST_MAC "\xFF\xFF\xFF\xFF\xFF\xFF"
    #define ETH_P_ARP 0x0806
#else
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <arpa/inet.h>
    #include <ifaddrs.h>
    #include <net/if.h>
    #include <netinet/ether.h>
    #define BROADCAST_MAC "\xFF\xFF\xFF\xFF\xFF\xFF"
    #define INVALID_SOCKET (-1)
    #define closesocket close
    #define GET_SOCKET_ERROR() errno
#endif

NetworkScanner::NetworkScanner() : m_sock(INVALID_SOCKET), m_initialized(false) {
    memset(&m_config, 0, sizeof(m_config));
}

NetworkScanner::~NetworkScanner() {
    close();
}

bool NetworkScanner::init(const char* interface_name) {
#ifdef _WIN32
    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        printf("[ERROR] WSAStartup failed\n");
        return false;
    }
#endif

    m_sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (m_sock == INVALID_SOCKET) {
        printf("[ERROR] Failed to create raw socket: %d\n", GET_SOCKET_ERROR());
        return false;
    }

    int opt = 1;
    if (setsockopt(m_sock, IPPROTO_IP, IP_HDRINCL, (char*)&opt, sizeof(opt)) < 0) {
        printf("[ERROR] Failed to set IP_HDRINCL\n");
        closesocket(m_sock);
        m_sock = INVALID_SOCKET;
        return false;
    }

    if (!getLocalInfo(m_config.local_mac, m_config.local_ip, m_config.gateway_ip)) {
        printf("[WARNING] Failed to get local network info\n");
    } else {
        printf("[INFO] Local IP: %d.%d.%d.%d, MAC: %02X:%02X:%02X:%02X:%02X:%02X\n",
               m_config.local_ip[0], m_config.local_ip[1], m_config.local_ip[2], m_config.local_ip[3],
               m_config.local_mac[0], m_config.local_mac[1], m_config.local_mac[2],
               m_config.local_mac[3], m_config.local_mac[4], m_config.local_mac[5]);
    }

    m_initialized = true;
    return true;
}

void NetworkScanner::close() {
    if (m_sock != INVALID_SOCKET) {
        closesocket(m_sock);
        m_sock = INVALID_SOCKET;
    }
#ifdef _WIN32
    WSACleanup();
#endif
    m_initialized = false;
}

bool NetworkScanner::getLocalInfo(unsigned char* mac, unsigned char* ip, unsigned char* gateway) {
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
    struct ifaddrs* ifaddr, * ifa;
    if (getifaddrs(&ifaddr) == -1) return false;

    for (ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_INET) {
            struct sockaddr_in* addr = (struct sockaddr_in*)ifa->ifa_addr;
            memcpy(ip, &addr->sin_addr, 4);

            if (ifa->ifa_flags & IFF_LOOPBACK) continue;
            if (!(ifa->ifa_flags & IFF_UP)) continue;
            if (!(ifa->ifa_flags & IFF_RUNNING)) continue;

            if (ifa->ifa_data && strncmp(ifa->ifa_name, "eth", 3) == 0) {
                struct ifreq ifr;
                strncpy(ifr.ifr_name, ifa->ifa_name, IFNAMSIZ - 1);
                int fd = socket(AF_INET, SOCK_DGRAM, 0);
                if (fd >= 0) {
                    if (ioctl(fd, SIOCGIFHWADDR, &ifr) == 0) {
                        memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
                    }
                    close(fd);
                }
                freeifaddrs(ifaddr);
                return true;
            }
        }
    }
    freeifaddrs(ifaddr);
    return false;
#endif
}

bool NetworkScanner::scanNetwork(const unsigned char* subnet_start, const unsigned char* subnet_end,
                                  std::vector<DeviceInfo>& devices) {
    devices.clear();

    unsigned char broadcast_mac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

    int start_ip = (subnet_start[0] << 24) | (subnet_start[1] << 16) |
                   (subnet_start[2] << 8) | subnet_start[3];
    int end_ip = (subnet_end[0] << 24) | (subnet_end[1] << 16) |
                 (subnet_end[2] << 8) | subnet_end[3];

    printf("[INFO] Scanning IP range: %d.%d.%d.%d - %d.%d.%d.%d\n",
           subnet_start[0], subnet_start[1], subnet_start[2], subnet_start[3],
           subnet_end[0], subnet_end[1], subnet_end[2], subnet_end[3]);

    for (int ip_int = start_ip; ip_int <= end_ip; ip_int++) {
        unsigned char target_ip[4];
        target_ip[0] = (ip_int >> 24) & 0xFF;
        target_ip[1] = (ip_int >> 16) & 0xFF;
        target_ip[2] = (ip_int >> 8) & 0xFF;
        target_ip[3] = ip_int & 0xFF;

        DeviceInfo device;
        if (arpScanSingle(target_ip, device)) {
            devices.push_back(device);
            printf("[+] Found: %d.%d.%d.%d (%02X:%02X:%02X:%02X:%02X:%02X)\n",
                   target_ip[0], target_ip[1], target_ip[2], target_ip[3],
                   device.mac[0], device.mac[1], device.mac[2],
                   device.mac[3], device.mac[4], device.mac[5]);
        }
    }

    return true;
}

bool NetworkScanner::arpScanSingle(const unsigned char* target_ip, DeviceInfo& device) {
    unsigned char send_buffer[sizeof(EthernetHeader) + sizeof(ArpHeader)];
    unsigned char recv_buffer[65536];

    EthernetHeader* eth = (EthernetHeader*)send_buffer;
    memcpy(eth->dest_mac, BROADCAST_MAC, 6);
    memcpy(eth->src_mac, m_config.local_mac, 6);
    eth->eth_type = htons(ETH_P_ARP);

    ARPProtocol::buildArpPacket(send_buffer + sizeof(EthernetHeader),
                                ARPProtocol::OP_ARP_REQUEST,
                                m_config.local_mac, m_config.local_ip,
                                BROADCAST_MAC, target_ip);

    struct sockaddr_in dest;
    memset(&dest, 0, sizeof(dest));
    dest.sin_family = AF_INET;
    memcpy(&dest.sin_addr, target_ip, 4);

    int sent = sendto(m_sock, (char*)send_buffer, sizeof(send_buffer), 0,
                      (struct sockaddr*)&dest, sizeof(dest));

    if (sent <= 0) {
        return false;
    }

    auto start = std::chrono::steady_clock::now();
    int timeout_ms = 500;

    while (true) {
        auto now = std::chrono::steady_clock::now();
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - start).count();

        if (elapsed > timeout_ms) {
            return false;
        }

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
                        memcmp(arp_header.target_ip, m_config.local_ip, 4) == 0 &&
                        memcmp(arp_header.sender_ip, target_ip, 4) == 0) {

                        memcpy(device.ip, target_ip, 4);
                        memcpy(device.mac, arp_header.sender_mac, 6);
                        device.is_alive = true;
                        device.last_seen = time(NULL);
                        return true;
                    }
                }
            }
        }
    }

    return false;
}