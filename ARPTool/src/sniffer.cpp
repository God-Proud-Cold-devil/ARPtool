#include "sniffer.h"
#include "arp.h"
#include <cstdio>
#include <cstring>
#include <ctime>
#include <algorithm>

#ifdef _WIN32
    #include <winsock2.h>
    #pragma comment(lib, "ws2_32.lib")
#else
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <arpa/inet.h>
    #define INVALID_SOCKET (-1)
    #define closesocket close
#endif

PacketSniffer::PacketSniffer() : m_sock(INVALID_SOCKET), m_initialized(false), m_running(false), m_filter_port(0) {}

PacketSniffer::~PacketSniffer() {
    close();
}

bool PacketSniffer::init() {
#ifdef _WIN32
    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        return false;
    }
#endif

    m_sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (m_sock == INVALID_SOCKET) {
        m_sock = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
        if (m_sock == INVALID_SOCKET) {
            return false;
        }
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(m_sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        closesocket(m_sock);
        m_sock = INVALID_SOCKET;
        return false;
    }

    unsigned long mode = 1;
#ifdef _WIN32
    ioctlsocket(m_sock, FIONBIO, &mode);
#else
    ioctl(m_sock, FIONBIO, &mode);
#endif

    m_initialized = true;
    return true;
}

void PacketSniffer::close() {
    stopSniff();
    if (m_sock != INVALID_SOCKET) {
        closesocket(m_sock);
        m_sock = INVALID_SOCKET;
    }
#ifdef _WIN32
    WSACleanup();
#endif
    m_initialized = false;
}

bool PacketSniffer::startSniff() {
    if (m_running || !m_initialized) return false;

    m_running = true;
    m_sniff_thread = std::thread(&PacketSniffer::sniffLoop, this);
    printf("[+] Packet sniffing started\n");
    return true;
}

void PacketSniffer::stopSniff() {
    if (m_running) {
        m_running = false;
        if (m_sniff_thread.joinable()) {
            m_sniff_thread.join();
        }
        printf("[+] Packet sniffing stopped\n");
    }
}

void PacketSniffer::setFilter(const std::string& protocol, unsigned short port) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_filter_protocol = protocol;
    m_filter_port = port;
}

void PacketSniffer::setCallback(std::function<void(const HttpPacket&)> callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_callback = callback;
}

void PacketSniffer::sniffLoop() {
    unsigned char buffer[65536];

    while (m_running) {
        int recv_len = recvfrom(m_sock, (char*)buffer, sizeof(buffer), 0, NULL, NULL);

        if (recv_len > 0) {
            parsePacket(buffer, recv_len);
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

bool PacketSniffer::parsePacket(const unsigned char* buffer, int length) {
    if (length < 20) return false;

    IpHeader* ip = (IpHeader*)buffer;
    int ip_header_len = (ip->version_ihl & 0x0F) * 4;

    if (length < ip_header_len + 20) return false;

    unsigned int src_ip = ntohl(ip->src_ip);
    unsigned int dst_ip = ntohl(ip->dst_ip);
    unsigned char proto = ip->protocol;

    if (proto == 6) {
        TcpHeader* tcp = (TcpHeader*)(buffer + ip_header_len);
        int tcp_header_len = ((tcp->data_offset >> 4) & 0x0F) * 4;

        unsigned short src_port = ntohs(tcp->src_port);
        unsigned short dst_port = ntohs(tcp->dst_port);

        int payload_len = length - ip_header_len - tcp_header_len;

        if (payload_len > 0) {
            const unsigned char* payload = buffer + ip_header_len + tcp_header_len;

            char src_ip_str[16], dst_ip_str[16];
            ipToString(src_ip, src_ip_str);
            ipToString(dst_ip, dst_ip_str);

            bool is_http = (dst_port == 80 || src_port == 80);
            bool is_https = (dst_port == 443 || src_port == 443);

            std::string info = "[TCP] " + std::string(src_ip_str) + ":" +
                              std::to_string(src_port) + " -> " +
                              std::string(dst_ip_str) + ":" +
                              std::to_string(dst_port);

            if (is_http) {
                std::string http_info = extractHttpInfo(payload, payload_len);
                if (!http_info.empty()) {
                    printf("%s | %s\n", info.c_str(), http_info.c_str());
                }
            }

            if (m_callback && payload_len > 4) {
                HttpPacket packet;
                parseHttpData(payload, payload_len, packet);
                if (!packet.method.empty()) {
                    m_callback(packet);
                }
            }
        }
    }

    return true;
}

std::string PacketSniffer::ipToString(unsigned int ip) {
    char str[16];
    sprintf(str, "%d.%d.%d.%d",
            (ip >> 24) & 0xFF,
            (ip >> 16) & 0xFF,
            (ip >> 8) & 0xFF,
            ip & 0xFF);
    return std::string(str);
}

void PacketSniffer::parseHttpData(const unsigned char* data, int length, HttpPacket& packet) {
    memset(&packet, 0, sizeof(packet));

    std::string payload(reinterpret_cast<const char*>(data), std::min(length, 4096));

    if (payload.find("GET ") == 0 || payload.find("POST ") == 0 ||
        payload.find("PUT ") == 0 || payload.find("DELETE ") == 0 ||
        payload.find("HTTP/") == 0) {

        size_t method_end = payload.find(' ');
        if (method_end != std::string::npos) {
            packet.method = payload.substr(0, method_end);
        }

        size_t url_start = method_end + 1;
        size_t url_end = payload.find(' ', url_start);
        if (url_end != std::string::npos) {
            packet.url = payload.substr(url_start, url_end - url_start);
        }

        size_t host_pos = payload.find("Host: ");
        if (host_pos != std::string::npos) {
            size_t host_end = payload.find("\r\n", host_pos);
            if (host_end != std::string::npos) {
                packet.host = payload.substr(host_pos + 6, host_end - host_pos - 6);
            }
        }

        size_t ua_pos = payload.find("User-Agent: ");
        if (ua_pos != std::string::npos) {
            size_t ua_end = payload.find("\r\n", ua_pos);
            if (ua_end != std::string::npos) {
                packet.user_agent = payload.substr(ua_pos + 12, ua_end - ua_pos - 12);
            }
        }

        size_t cookie_pos = payload.find("Cookie: ");
        if (cookie_pos != std::string::npos) {
            size_t cookie_end = payload.find("\r\n", cookie_pos);
            if (cookie_end != std::string::npos) {
                packet.cookie = payload.substr(cookie_pos + 8, cookie_end - cookie_pos - 8);
            }
        }

        packet.timestamp = time(NULL);
    }
}

std::string PacketSniffer::extractHttpInfo(const unsigned char* data, int length) {
    HttpPacket packet;
    parseHttpData(data, length, packet);

    if (!packet.method.empty()) {
        std::string info = packet.method + " " + packet.url;
        if (!packet.host.empty()) {
            info += " [Host: " + packet.host + "]";
        }
        if (!packet.user_agent.empty()) {
            info += " [UA: " + packet.user_agent + "]";
        }
        return info;
    }

    return "";
}

PacketLogger::PacketLogger() : m_log_file(nullptr) {}

PacketLogger::~PacketLogger() {
    closeLogFile();
}

bool PacketLogger::openLogFile(const std::string& filename) {
    m_log_file = fopen(filename.c_str(), "a");
    if (!m_log_file) return false;
    m_filename = filename;
    return true;
}

void PacketLogger::closeLogFile() {
    if (m_log_file) {
        fclose(m_log_file);
        m_log_file = nullptr;
    }
}

void PacketLogger::logPacket(const std::string& info) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_log_file) {
        time_t now = time(NULL);
        char time_str[32];
        strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", localtime(&now));
        fprintf(m_log_file, "[%s] %s\n", time_str, info.c_str());
        fflush(m_log_file);
    }
}

void PacketLogger::logHttpPacket(const HttpPacket& packet) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_log_file) {
        time_t now = time(NULL);
        char time_str[32];
        strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", localtime(&now));

        fprintf(m_log_file, "\n========== HTTP Packet [%s] ==========\n", time_str);
        fprintf(m_log_file, "Method: %s\n", packet.method.c_str());
        fprintf(m_log_file, "URL: %s\n", packet.url.c_str());
        fprintf(m_log_file, "Host: %s\n", packet.host.c_str());
        if (!packet.user_agent.empty()) {
            fprintf(m_log_file, "User-Agent: %s\n", packet.user_agent.c_str());
        }
        if (!packet.cookie.empty()) {
            fprintf(m_log_file, "Cookie: %s\n", packet.cookie.c_str());
        }
        if (!packet.data.empty()) {
            fprintf(m_log_file, "Data: %s\n", packet.data.c_str());
        }
        fprintf(m_log_file, "=========================================\n\n");
        fflush(m_log_file);
    }
}

void PacketLogger::logArpPacket(const unsigned char* buffer, int length) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_log_file) {
        time_t now = time(NULL);
        char time_str[32];
        strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", localtime(&now));

        fprintf(m_log_file, "\n========== ARP Packet [%s] ==========\n", time_str);
        fprintf(m_log_file, "Raw data (%d bytes):\n", length);
        for (int i = 0; i < std::min(length, 64); i++) {
            fprintf(m_log_file, "%02X ", buffer[i]);
            if ((i + 1) % 16 == 0) fprintf(m_log_file, "\n");
        }
        fprintf(m_log_file, "\n=====================================\n\n");
        fflush(m_log_file);
    }
}