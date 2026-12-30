#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
constexpr uint16_t kTypeA = 1;
constexpr uint16_t kTypeAAAA = 28;
constexpr uint16_t kClassIN = 1;

uint16_t read16(const std::vector<uint8_t>& b, size_t p) {
    if (p + 2 > b.size()) throw std::runtime_error("truncated DNS message");
    return static_cast<uint16_t>((b[p] << 8) | b[p + 1]);
}

uint32_t read32(const std::vector<uint8_t>& b, size_t p) {
    if (p + 4 > b.size()) throw std::runtime_error("truncated DNS message");
    return (static_cast<uint32_t>(b[p]) << 24) |
           (static_cast<uint32_t>(b[p + 1]) << 16) |
           (static_cast<uint32_t>(b[p + 2]) << 8) | b[p + 3];
}

void append16(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v));
}

std::vector<uint8_t> make_query(const std::string& hostname, uint16_t type,
                               uint16_t id) {
    std::vector<uint8_t> q;
    append16(q, id);
    append16(q, 0x0100); // RD=1, standard query
    append16(q, 1);      // QDCOUNT
    append16(q, 0);      // ANCOUNT
    append16(q, 0);      // NSCOUNT
    append16(q, 0);      // ARCOUNT

    std::string name = hostname;
    if (!name.empty() && name.back() == '.') name.pop_back();
    if (name.empty()) throw std::runtime_error("hostname must not be empty");
    size_t start = 0;
    while (start < name.size()) {
        const size_t dot = name.find('.', start);
        const size_t end = dot == std::string::npos ? name.size() : dot;
        const size_t length = end - start;
        if (length == 0 || length > 63)
            throw std::runtime_error("hostname has an empty or overlong label");
        q.push_back(static_cast<uint8_t>(length));
        q.insert(q.end(), name.begin() + start, name.begin() + end);
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    q.push_back(0);
    append16(q, type);
    append16(q, kClassIN);
    if (q.size() > 512) throw std::runtime_error("DNS query is too large");
    return q;
}

// Decode a possibly compressed DNS name and return the offset after its encoded form.
std::string decode_name(const std::vector<uint8_t>& b, size_t& pos) {
    std::string name;
    size_t cursor = pos;
    size_t next = pos;
    bool jumped = false;
    size_t hops = 0;
    while (true) {
        if (cursor >= b.size()) throw std::runtime_error("truncated DNS name");
        const uint8_t length = b[cursor++];
        if ((length & 0xC0) == 0xC0) {
            if (cursor >= b.size()) throw std::runtime_error("truncated DNS pointer");
            const size_t target = ((length & 0x3F) << 8) | b[cursor++];
            if (target >= b.size() || ++hops > b.size())
                throw std::runtime_error("invalid DNS compression pointer");
            if (!jumped) next = cursor;
            jumped = true;
            cursor = target;
            continue;
        }
        if ((length & 0xC0) != 0) throw std::runtime_error("invalid DNS label");
        if (length == 0) {
            if (!jumped) next = cursor;
            break;
        }
        if (cursor + length > b.size()) throw std::runtime_error("truncated DNS label");
        if (!name.empty()) name.push_back('.');
        name.append(reinterpret_cast<const char*>(b.data() + cursor), length);
        cursor += length;
        if (!jumped) next = cursor;
    }
    pos = next;
    return name.empty() ? "." : name;
}

int wait_fd(int fd, short events, std::chrono::steady_clock::time_point deadline) {
    for (;;) {
        auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (left < 0) left = 0;
        pollfd pfd{fd, events, 0};
        int rc = poll(&pfd, 1, static_cast<int>(left));
        if (rc > 0) {
            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))
                throw std::runtime_error("socket error while waiting for DNS server");
            return 1;
        }
        if (rc == 0) return 0;
        if (errno != EINTR) throw std::runtime_error(std::string("poll: ") + std::strerror(errno));
    }
}

void send_all(int fd, const uint8_t* data, size_t size,
              std::chrono::steady_clock::time_point deadline) {
    size_t sent = 0;
    while (sent < size) {
        if (!wait_fd(fd, POLLOUT, deadline)) throw std::runtime_error("DNS TCP send timed out");
        ssize_t n = send(fd, data + sent, size - sent, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) throw std::runtime_error(std::string("send: ") + std::strerror(errno));
        if (n == 0) throw std::runtime_error("DNS TCP connection closed during send");
        sent += static_cast<size_t>(n);
    }
}

void recv_all(int fd, uint8_t* data, size_t size,
              std::chrono::steady_clock::time_point deadline) {
    size_t received = 0;
    while (received < size) {
        if (!wait_fd(fd, POLLIN, deadline)) throw std::runtime_error("DNS TCP response timed out");
        ssize_t n = recv(fd, data + received, size - received, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) throw std::runtime_error(std::string("recv: ") + std::strerror(errno));
        if (n == 0) throw std::runtime_error("DNS TCP connection closed before full response");
        received += static_cast<size_t>(n);
    }
}

std::vector<uint8_t> tcp_query(const sockaddr* server, socklen_t server_len,
                               int family, const std::vector<uint8_t>& query,
                               int timeout_seconds) {
    int fd = socket(family, SOCK_STREAM, 0);
    if (fd < 0) throw std::runtime_error(std::string("TCP socket: ") + std::strerror(errno));
    struct Guard { int fd; ~Guard() { if (fd >= 0) close(fd); } } guard{fd};

    // Use a nonblocking connect so the configured timeout also covers connection setup.
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        throw std::runtime_error(std::string("fcntl: ") + std::strerror(errno));
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_seconds);
    int rc = connect(fd, server, server_len);
    if (rc < 0 && errno != EINPROGRESS)
        throw std::runtime_error(std::string("DNS TCP connect: ") + std::strerror(errno));
    if (rc < 0) {
        if (!wait_fd(fd, POLLOUT, deadline)) throw std::runtime_error("DNS TCP connection timed out");
        int error = 0; socklen_t error_len = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_len) < 0 || error != 0)
            throw std::runtime_error(std::string("DNS TCP connect: ") + std::strerror(error ? error : errno));
    }
    if (fcntl(fd, F_SETFL, flags) < 0)
        throw std::runtime_error(std::string("fcntl: ") + std::strerror(errno));

    std::vector<uint8_t> framed;
    append16(framed, static_cast<uint16_t>(query.size()));
    framed.insert(framed.end(), query.begin(), query.end());
    send_all(fd, framed.data(), framed.size(), deadline);
    std::array<uint8_t, 2> length{};
    recv_all(fd, length.data(), length.size(), deadline);
    const size_t response_size = (static_cast<size_t>(length[0]) << 8) | length[1];
    if (response_size < 12) throw std::runtime_error("invalid DNS TCP response length");
    std::vector<uint8_t> response(response_size);
    recv_all(fd, response.data(), response.size(), deadline);
    return response;
}

std::string rcode_name(uint8_t code) {
    switch (code) {
        case 0: return "NOERROR"; case 1: return "FORMERR"; case 2: return "SERVFAIL";
        case 3: return "NXDOMAIN"; case 4: return "NOTIMP"; case 5: return "REFUSED";
        default: return "RCODE(" + std::to_string(code) + ")";
    }
}

void parse_response(const std::vector<uint8_t>& b, uint16_t id, uint16_t wanted_type) {
    if (b.size() < 12) throw std::runtime_error("DNS response shorter than header");
    if (read16(b, 0) != id) throw std::runtime_error("response transaction ID does not match query");
    const uint16_t flags = read16(b, 2);
    if (!(flags & 0x8000)) throw std::runtime_error("packet is not a DNS response");
    if (((flags >> 11) & 0x0F) != 0) throw std::runtime_error("unexpected DNS opcode");
    const uint8_t rcode = flags & 0x0F;
    std::cout << "Response code: " << rcode_name(rcode) << "\n";
    std::cout << "Flags: QR=1 TC=" << ((flags >> 9) & 1) << " RD=" << ((flags >> 8) & 1)
              << " RA=" << ((flags >> 7) & 1) << " AA=" << ((flags >> 10) & 1) << "\n";
    if (rcode != 0) throw std::runtime_error("DNS server returned " + rcode_name(rcode));

    const uint16_t qd = read16(b, 4), an = read16(b, 6);
    const uint16_t ns = read16(b, 8), ar = read16(b, 10);
    size_t pos = 12;
    for (uint16_t i = 0; i < qd; ++i) {
        (void)decode_name(b, pos);
        if (pos + 4 > b.size()) throw std::runtime_error("truncated question section");
        pos += 4;
    }

    bool found = false;
    for (uint32_t i = 0; i < static_cast<uint32_t>(an) + ns + ar; ++i) {
        std::string owner = decode_name(b, pos);
        if (pos + 10 > b.size()) throw std::runtime_error("truncated resource record");
        const uint16_t type = read16(b, pos), klass = read16(b, pos + 2);
        const uint32_t ttl = read32(b, pos + 4);
        const uint16_t rdlength = read16(b, pos + 8);
        pos += 10;
        if (pos + rdlength > b.size()) throw std::runtime_error("RDATA exceeds DNS message");
        if (i < an && klass == kClassIN && type == wanted_type) {
            char address[INET6_ADDRSTRLEN]{};
            const int af = type == kTypeA ? AF_INET : AF_INET6;
            const size_t expected = type == kTypeA ? 4 : 16;
            if (rdlength == expected && inet_ntop(af, b.data() + pos, address, sizeof(address))) {
                std::cout << owner << "  " << ttl << "s  " << (type == kTypeA ? "A" : "AAAA")
                          << "  " << address << "\n";
                found = true;
            }
        }
        pos += rdlength;
    }
    if (!found) std::cout << "No matching address records in the answer section.\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 4 || argc > 5) {
        std::cerr << "Usage: " << argv[0] << " <dns-server> <A|AAAA> <hostname> [timeout-seconds]\n"
                  << "Example: " << argv[0] << " 127.0.0.1 AAAA example.com 3\n";
        return 2;
    }
    try {
        const std::string server_name = argv[1];
        const std::string type_name = argv[2];
        const std::string hostname = argv[3];
        int timeout_seconds = argc == 5 ? std::stoi(argv[4]) : 3;
        if (timeout_seconds <= 0 || timeout_seconds > 300)
            throw std::runtime_error("timeout must be from 1 to 300 seconds");
        uint16_t type;
        if (type_name == "A") type = kTypeA;
        else if (type_name == "AAAA") type = kTypeAAAA;
        else throw std::runtime_error("type must be A or AAAA");

        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_DGRAM;
        addrinfo* raw = nullptr;
        int gai = getaddrinfo(server_name.c_str(), "53", &hints, &raw);
        if (gai != 0) throw std::runtime_error(std::string("resolve DNS server: ") + gai_strerror(gai));
        struct AddrGuard { addrinfo* p; ~AddrGuard() { if (p) freeaddrinfo(p); } } addr_guard{raw};

        uint16_t id = static_cast<uint16_t>((getpid() ^ std::chrono::steady_clock::now().time_since_epoch().count()) & 0xFFFF);
        auto query = make_query(hostname, type, id);
        std::vector<uint8_t> response;
        bool queried = false;
        addrinfo* used_server = nullptr;
        std::string last_error = "no usable address for DNS server";
        for (addrinfo* ai = raw; ai; ai = ai->ai_next) {
            int fd = socket(ai->ai_family, SOCK_DGRAM, 0);
            if (fd < 0) { last_error = std::string("UDP socket: ") + std::strerror(errno); continue; }
            if (connect(fd, ai->ai_addr, ai->ai_addrlen) < 0) {
                last_error = std::string("UDP connect: ") + std::strerror(errno); close(fd); continue;
            }
            ssize_t sent = send(fd, query.data(), query.size(), 0);
            if (sent != static_cast<ssize_t>(query.size())) {
                last_error = std::string("UDP send: ") + std::strerror(errno); close(fd); continue;
            }
            pollfd pfd{fd, POLLIN, 0};
            int poll_rc;
            do { poll_rc = poll(&pfd, 1, timeout_seconds * 1000); } while (poll_rc < 0 && errno == EINTR);
            if (poll_rc == 0) { last_error = "DNS UDP query timed out"; close(fd); continue; }
            if (poll_rc < 0) { last_error = std::string("poll: ") + std::strerror(errno); close(fd); continue; }
            std::array<uint8_t, 65535> buffer{};
            ssize_t n = recv(fd, buffer.data(), buffer.size(), 0);
            if (n < 0) { last_error = std::string("UDP receive: ") + std::strerror(errno); close(fd); continue; }
            response.assign(buffer.begin(), buffer.begin() + n);
            close(fd);
            queried = true;
            used_server = ai;
            break;
        }
        if (!queried) throw std::runtime_error(last_error);

        if (response.size() >= 4 && (read16(response, 2) & 0x0200)) {
            std::cout << "UDP response was truncated (TC=1); retrying over TCP.\n";
            response = tcp_query(used_server->ai_addr, used_server->ai_addrlen,
                                 used_server->ai_family, query, timeout_seconds);
        }
        parse_response(response, id, type);
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "dns_client: " << e.what() << "\n";
        return 1;
    }
}
