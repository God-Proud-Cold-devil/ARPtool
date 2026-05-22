#pragma once

#include <string>
#include <vector>
#include <atomic>
#include <thread>
#include <mutex>

#ifdef _WIN32
    #include <winsock2.h>
    #include <iphlpapi.h>
    #pragma comment(lib, "iphlpapi.lib")
    #pragma comment(lib, "ws2_32.lib")
    #define BROADCAST_MAC "\xFF\xFF\xFF\xFF\xFF\xFF"
    #define INVALID_SOCKET (INVALID_SOCKET)
#else
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <arpa/inet.h>
    #include <unistd.h>
    #include <net/if.h>
    #include <sys/ioctl.h>
    #define BROADCAST_MAC "\xFF\xFF\xFF\xFF\xFF\xFF"
    #define INVALID_SOCKET (-1)
    #define closesocket close
    #define GET_SOCKET_ERROR() errno
#endif

struct AttackConfig {
    unsigned char target_ip[4];
    unsigned char gateway_ip[4];
    unsigned char target_mac[6];
    unsigned char gateway_mac[6];
    unsigned char local_mac[6];
    unsigned char local_ip[4];
    float interval_ms;
    bool bidirectional;
    bool continuous;
};

struct ArpEntry {
    unsigned char ip[4];
    unsigned char mac[6];
    bool is_static;
    time_t timestamp;
};

class ArpSpoofer {
public:
    ArpSpoofer();
    ~ArpSpoofer();

    bool init();
    void close();

    bool startSpoof(const AttackConfig& config);
    void stopSpoof();

    bool sendArpReply(const unsigned char* target_ip, const unsigned char* target_mac,
                      const unsigned char* spoof_ip, const unsigned char* spoof_mac);
    bool restoreArpTable(const unsigned char* target_ip, const unsigned char* target_mac,
                         const unsigned char* real_ip, const unsigned char* real_mac);

    void restoreAllEntries();
    bool getMacFromIp(const unsigned char* ip, unsigned char* mac);
    bool getLocalMacAndIP(unsigned char* mac, unsigned char* ip, unsigned char* gateway);

private:
    SOCKET m_sock;
    bool m_initialized;
    std::atomic<bool> m_running;
    std::thread m_spoof_thread;
    std::mutex m_mutex;
    AttackConfig m_config;
    std::vector<ArpEntry> m_original_entries;

    void spoofLoop();
    bool sendArpPacket(const unsigned char* dest_mac, const unsigned char* src_mac,
                       const unsigned char* sender_ip, const unsigned char* sender_mac,
                       const unsigned char* target_ip, const unsigned char* target_mac,
                       unsigned short opcode);
};