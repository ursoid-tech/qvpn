.DEFAULT_GOAL := all

CC ?= gcc
AR ?= ar
CODEC_TARGET ?= native
UNAME_S := $(shell uname -s)

QLINQ_DIR := deps/qlinq
QLINQ_LIB := $(QLINQ_DIR)/libqlinq.a

ifeq ($(UNAME_S),Darwin)
  OPENSSL_PREFIX ?= $(shell brew --prefix openssl@3 2>/dev/null || echo /opt/homebrew/opt/openssl)
  OPENSSL_CFLAGS ?= $(shell pkg-config --cflags openssl 2>/dev/null || echo -I$(OPENSSL_PREFIX)/include)
  OPENSSL_LIBS ?= $(shell pkg-config --libs openssl 2>/dev/null || echo -L$(OPENSSL_PREFIX)/lib -lssl -lcrypto)
  LDFLAGS_SYS := $(OPENSSL_LIBS) -lpthread -ldl -lm
else
  OPENSSL_CFLAGS ?= $(shell pkg-config --cflags openssl 2>/dev/null)
  OPENSSL_LIBS ?= $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)
  LDFLAGS_SYS := -lpthread -lrt -ldl -lm $(OPENSSL_LIBS)
endif

CFLAGS ?= -O2
CFLAGS_COMMON := -Wall -Wextra -Wvla -std=c11 -g -D_GNU_SOURCE -D_DEFAULT_SOURCE \
                 -DQUICLY_HAVE_FLEXICAST=1 -DQUICLY_LOCAL_ACTIVE_CONNECTION_ID_LIMIT=8
SANITIZER_FLAGS := -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize=pointer-overflow
INCLUDES := -Iinclude -Isrc -I$(QLINQ_DIR)/src/common \
            -I$(QLINQ_DIR)/deps/nanors -I$(QLINQ_DIR)/deps/nanors/deps/obl \
            -I$(QLINQ_DIR)/deps/nanorq/include -I$(QLINQ_DIR)/deps/nanorq/deps \
            -isystem $(QLINQ_DIR)/deps/quicly/include \
            -isystem $(QLINQ_DIR)/deps/quicly/deps/picotls/include \
            -I$(QLINQ_DIR)/deps/quicly/deps/klib $(OPENSSL_CFLAGS)

CORE_SRCS := src/crypto.c src/packet.c src/os.c src/tunnel.c
CORE_OBJS := $(CORE_SRCS:.c=.o)

all: qlinq-vpn nm-client

$(QLINQ_LIB):
	$(MAKE) -C $(QLINQ_DIR) CODEC_TARGET=$(CODEC_TARGET) libqlinq.a

src/%.o: src/%.c include/qlinq_vpn.h src/crypto.h src/os.h
	$(CC) $(CFLAGS_COMMON) $(INCLUDES) $(CFLAGS) -c $< -o $@

libqlinq-vpn.a: $(CORE_OBJS)
	rm -f $@.tmp
	$(AR) rcs $@.tmp $(CORE_OBJS)
	mv $@.tmp $@

qlinq-vpn: src/main.o libqlinq-vpn.a $(QLINQ_LIB)
	$(CC) $(CFLAGS) -o $@ src/main.o libqlinq-vpn.a $(QLINQ_LIB) $(LDFLAGS_SYS)

nm-client: libqlinq-vpn.a $(QLINQ_LIB)
	@if [ "$(UNAME_S)" = "Linux" ] && [ -f clients/network-manager/Makefile ]; then \
		$(MAKE) -C clients/network-manager CC="$(CC)" CFLAGS="$(CFLAGS)" all; \
	fi

t/test_core: t/test_core.c clients/ios/QlinqVPNTunnel/QlinqVpnBridge.c libqlinq-vpn.a $(QLINQ_LIB)
	$(CC) $(CFLAGS_COMMON) $(INCLUDES) $(CFLAGS) -o $@ t/test_core.c clients/ios/QlinqVPNTunnel/QlinqVpnBridge.c libqlinq-vpn.a $(QLINQ_LIB) $(LDFLAGS_SYS)

check: all t/test_core
	./t/test_core
	@if [ "$(UNAME_S)" = "Linux" ] && [ -f clients/network-manager/Makefile ]; then \
		$(MAKE) -C clients/network-manager check; \
	fi

check-sanitize:
	$(MAKE) clean
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
	UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
	$(MAKE) check CC=clang CFLAGS="$(SANITIZER_FLAGS)"

FORMAT_SOURCES := $(shell find include src t clients/network-manager clients/android/app/src/main/cpp clients/ios/QlinqVPNTunnel -type f \( -name '*.c' -o -name '*.h' \) 2>/dev/null)

indent:
	@if [ -n "$(FORMAT_SOURCES)" ]; then clang-format -style=file -i $(FORMAT_SOURCES); fi

PREFIX ?= /usr/local
DESTDIR ?=
install: qlinq-vpn
	install -d $(DESTDIR)$(PREFIX)/sbin
	install -m 755 qlinq-vpn $(DESTDIR)$(PREFIX)/sbin/qlinq-vpn

clean:
	rm -f qlinq-vpn libqlinq-vpn.a libqlinq-vpn.a.tmp src/*.o src/*.d t/test_core
	@if [ -f clients/network-manager/Makefile ]; then $(MAKE) -C clients/network-manager clean; fi

.PHONY: all nm-client check check-sanitize indent install clean
