#pragma once

#include <string>
#include <vector>
#include <map>
#include <mutex>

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
    #include <unistd.h>
    #include <netinet/ether.h>
    #define BROADCAST_MAC "\xFF\xFF\xFF\xFF\xFF\xFF"
    #define INVALID_SOCKET (-1)
    #define closesocket close
    #define GET_SOCKET_ERROR() errno
#endif

#pragma pack(push, 1)
struct DeviceInfo {
    unsigned char ip[4];
    unsigned char mac[6];
    bool is_alive;
    time_t last_seen;
    std::string hostname;
};
#pragma pack(pop)

struct ScanConfig {
    unsigned char target_ip[4];
    unsigned char gateway_ip[4];
    unsigned char local_mac[6];
    unsigned char local_ip[4];
    int timeout_ms;
    int retries;
    bool resolve_hostname;
};

class NetworkScanner {
public:
    NetworkScanner();
    ~NetworkScanner();

    bool init(const char* interface_name);
    void close();

    bool scanNetwork(const unsigned char* subnet_start, const unsigned char* subnet_end,
                     std::vector<DeviceInfo>& devices);
    bool arpScanSingle(const unsigned char* target_ip, DeviceInfo& device);
    bool getLocalInfo(unsigned char* mac, unsigned char* ip, unsigned char* gateway);

private:
    SOCKET m_sock;
    bool m_initialized;
    ScanConfig m_config;
    std::mutex m_mutex;

    bool sendArpRequest(const unsigned char* target_ip);
    bool receiveArpResponse(std::vector<DeviceInfo>& devices, int timeout_ms);
};