CXX ?= g++
CXXFLAGS ?= -O2
PKG_CONFIG ?= pkg-config
INSTALL ?= install
prefix ?= /usr/local
bindir ?= $(prefix)/bin
sysconfdir ?= /etc
localstatedir ?= /var
docdir ?= $(prefix)/share/doc/dnsink
systemdunitdir ?= $(shell $(PKG_CONFIG) --variable=systemdsystemunitdir systemd)

common = packet.o rules.o
packages = libnetfilter_queue CLI11
main.o: private includes = $(shell $(PKG_CONFIG) --cflags $(packages)) \
	-DDB_PATH='"$(localstatedir)/lib/dnsink/rules.db"' \
	-DCONF_PATH='"$(sysconfdir)/dnsink/dnsink.conf"'
tests.o: private includes = $(shell $(PKG_CONFIG) --cflags gtest_main)

.PHONY: all check integration install install-systemd clean
all: dnsink

dnsink: main.o $(common)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ $^ $(shell $(PKG_CONFIG) --libs $(packages)) -lgdbm $(LDLIBS)

tests: tests.o $(common)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ $^ $(shell $(PKG_CONFIG) --libs gtest_main) -lgdbm $(LDLIBS)

%.o: %.cpp
	$(CXX) $(CPPFLAGS) $(includes) $(CXXFLAGS) -std=c++20 -Wall -Wextra -MMD -MP -c $< -o $@

check: tests
	./tests

integration: dnsink
	python3 integration.py

install: dnsink
	$(INSTALL) -D -m755 dnsink "$(DESTDIR)$(bindir)/dnsink"
	$(INSTALL) -d "$(DESTDIR)$(docdir)"
	$(INSTALL) -m644 README.md dnsink.nft dnsink.conf rules.txt "$(DESTDIR)$(docdir)/"

install-systemd:
	test -n "$(systemdunitdir)"
	$(INSTALL) -d "$(DESTDIR)$(systemdunitdir)"
	sed 's|@bindir@|$(bindir)|g' dnsink.service.in > "$(DESTDIR)$(systemdunitdir)/dnsink.service"
	chmod 644 "$(DESTDIR)$(systemdunitdir)/dnsink.service"

clean:
	$(RM) dnsink tests *.o *.d

-include main.d packet.d rules.d tests.d
