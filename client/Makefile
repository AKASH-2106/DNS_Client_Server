CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Wpedantic

.PHONY: all clean
all: dns_client

dns_client: dns_client.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

clean:
	rm -f dns_client
