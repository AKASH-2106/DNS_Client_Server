# Minimal DNS client (Linux, C++17)

This client builds DNS queries directly and sends them through Linux UDP sockets. It supports A and AAAA questions, decodes compressed DNS names, parses answer resource records, reports common DNS response codes, enforces a query timeout, and retries over TCP if the UDP response has the `TC` (truncated) flag set.

## Build

```sh
make
```

Or compile directly:

```sh
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic dns_client.cpp -o dns_client
```

## Run

```sh
./dns_client <dns-server> <A|AAAA> <hostname> [timeout-seconds]
```

Examples:

```sh
# Local BIND listening on loopback
./dns_client 127.0.0.1 A example.com
./dns_client 127.0.0.1 AAAA example.com 5

# External DNS resolvers
./dns_client 1.1.1.1 A www.iana.org
./dns_client 8.8.8.8 AAAA www.iana.org
```

The resolver can be specified as an IPv4 or IPv6 address, or a hostname. The port is currently fixed at 53. Exit status is 0 for a successful DNS response (including an empty answer), 1 for a DNS/network/protocol error, and 2 for invalid command-line usage.

## Check against BIND

If BIND (`named`) is already configured and listening on `127.0.0.1:53`, run the local examples above. To check the server independently, compare with:

```sh
dig @127.0.0.1 example.com A
dig @127.0.0.1 example.com AAAA
```

For a quick isolated test server, BIND can be configured with a local zone. For example, add a zone to `named.conf`:

```conf
zone "test" {
    type master;
    file "/etc/bind/db.test";
};
```

Create `/etc/bind/db.test`:

```dns
$TTL 60
@ IN SOA ns.test. hostmaster.test. (1 3600 600 86400 60)
  IN NS  ns.test.
ns IN A   127.0.0.1
www IN A  192.0.2.10
www IN AAAA 2001:db8::10
```

Validate and reload using the commands appropriate for your distribution (commonly `named-checkconf`, `named-checkzone test /etc/bind/db.test`, then `rndc reload`). Query with:

```sh
./dns_client 127.0.0.1 A www.test
./dns_client 127.0.0.1 AAAA www.test
```

You can test error handling with a nonexistent name (`missing.test`) and timeout handling against a non-listening address or a firewall-dropped DNS port. Public DNS servers may synthesize answers or block queries from some networks, so compare results with `dig` from the same host.

## Capture packets

Capture DNS traffic on loopback for BIND, or replace `lo` with the active network interface for an external resolver:

```sh
sudo tcpdump -ni lo -vvv -s0 -w dns-client.pcap 'port 53'
./dns_client 127.0.0.1 AAAA www.test
```

Stop `tcpdump` with Ctrl-C and open `dns-client.pcap` in Wireshark. You should see the DNS question, transaction ID, requested type, response flags and records. To inspect TCP fallback traffic, use a response deliberately truncated by your test server and confirm a TCP SYN and a DNS-over-TCP message after the UDP response with `TC=1`. For a live textual capture, omit `-w dns-client.pcap`.

## Scope

This is an educational client: it sends one question per query and prints matching A/AAAA records from the answer section. It does not implement EDNS, DNSSEC validation, search domains, `/etc/resolv.conf` discovery, CNAME chain resolution, or retries across multiple DNS servers.
