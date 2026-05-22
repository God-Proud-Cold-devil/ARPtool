#pragma once

#include <string>
#include <vector>
#include <atomic>
#include <thread>
#include <functional>
#include <mutex>

#pragma pack(push, 1)
struct IpHeader {
    unsigned char version_ihl;
    unsigned char tos;
    unsigned short total_length;
    unsigned short id;
    unsigned short flags_offset;
    unsigned char ttl;
    unsigned char protocol;
    unsigned short checksum;
    unsigned int src_ip;
    unsigned int dst_ip;
};

struct TcpHeader {
    unsigned short src_port;
    unsigned short dst_port;
    unsigned int seq_num;
    unsigned int ack_num;
    unsigned char data_offset;
    unsigned char flags;
    unsigned short window;
    unsigned short checksum;
    unsigned short urgent_ptr;
};

struct HttpPacket {
    std::string method;
    std::string url;
    std::string host;
    std::string user_agent;
    std::string cookie;
    std::string data;
    unsigned int src_ip;
    unsigned int dst_ip;
    unsigned short src_port;
    unsigned short dst_port;
    time_t timestamp;
};
#pragma pack(pop)

class PacketSniffer {
public:
    PacketSniffer();
    ~PacketSniffer();

    bool init();
    void close();

    bool startSniff();
    void stopSniff();

    void setFilter(const std::string& protocol, unsigned short port = 0);
    void setCallback(std::function<void(const HttpPacket&)> callback);

    static std::string ipToString(unsigned int ip);
    static void parseHttpData(const unsigned char* data, int length, HttpPacket& packet);
    static std::string extractHttpInfo(const unsigned char* data, int length);

private:
    SOCKET m_sock;
    bool m_initialized;
    std::atomic<bool> m_running;
    std::thread m_sniff_thread;
    std::mutex m_mutex;
    std::string m_filter_protocol;
    unsigned short m_filter_port;
    std::function<void(const HttpPacket&)> m_callback;

    void sniffLoop();
    bool parsePacket(const unsigned char* buffer, int length);
};

class PacketLogger {
public:
    PacketLogger();
    ~PacketLogger();

    bool openLogFile(const std::string& filename);
    void closeLogFile();

    void logPacket(const std::string& info);
    void logHttpPacket(const HttpPacket& packet);
    void logArpPacket(const unsigned char* buffer, int length);

private:
    FILE* m_log_file;
    std::mutex m_mutex;
    std::string m_filename;
};