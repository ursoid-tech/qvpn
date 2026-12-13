.DEFAULT_GOAL := all

CC ?= gcc
AR ?= ar
CODEC_TARGET ?= native
UNAME_S := $(shell uname -s)
WITH_NM ?= $(if $(filter Linux,$(UNAME_S)),$(shell pkg-config --exists gio-2.0 gio-unix-2.0 2>/dev/null && echo 1 || echo 0),0)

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
DEPFLAGS := -MD -MP
SANITIZER_FLAGS := -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize=pointer-overflow
INCLUDES := -Iinclude -Isrc -I$(QLINQ_DIR)/src/common \
            -I$(QLINQ_DIR)/deps/nanors -I$(QLINQ_DIR)/deps/nanorq/deps/obl \
            -I$(QLINQ_DIR)/deps/nanorq/include -I$(QLINQ_DIR)/deps/nanorq/deps \
            -isystem $(QLINQ_DIR)/deps/quicly/include \
            -isystem $(QLINQ_DIR)/deps/quicly/deps/picotls/include \
            -I$(QLINQ_DIR)/deps/quicly/deps/klib $(OPENSSL_CFLAGS)

CORE_SRCS := src/crypto.c src/packet.c src/os.c src/tunnel.c
CORE_OBJS := $(CORE_SRCS:.c=.o)

all: qlinq-vpn nm-client

bootstrap-deps:
	sh scripts/bootstrap-deps.sh

$(QLINQ_LIB): FORCE
	@test -f $(QLINQ_DIR)/Makefile || { echo 'Missing transport sources: run make bootstrap-deps' >&2; exit 1; }
	$(MAKE) -C $(QLINQ_DIR) CC="$(CC)" CFLAGS="$(CFLAGS)" CODEC_TARGET=$(CODEC_TARGET) libqlinq.a

define BUILD_CONFIG
CC=$(CC)
AR=$(AR)
CFLAGS=$(CFLAGS)
CPPFLAGS=$(CPPFLAGS)
LDFLAGS=$(LDFLAGS)
LDFLAGS_SYS=$(LDFLAGS_SYS)
CFLAGS_COMMON=$(CFLAGS_COMMON)
INCLUDES=$(INCLUDES)
endef

.build-config: FORCE
	$(file >$@.tmp,$(BUILD_CONFIG))
	@cmp -s $@.tmp $@ && rm -f $@.tmp || mv $@.tmp $@

src/%.o: src/%.c .build-config
	$(CC) $(CPPFLAGS) $(CFLAGS_COMMON) $(DEPFLAGS) $(INCLUDES) $(CFLAGS) -c $< -o $@

libqlinq-vpn.a: $(CORE_OBJS)
	rm -f $@.tmp
	$(AR) rcs $@.tmp $(CORE_OBJS)
	mv $@.tmp $@

qlinq-vpn: src/main.o libqlinq-vpn.a $(QLINQ_LIB)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ src/main.o libqlinq-vpn.a $(QLINQ_LIB) $(LDFLAGS_SYS)

nm-client: libqlinq-vpn.a $(QLINQ_LIB)
	@if [ "$(WITH_NM)" = "1" ]; then \
		$(MAKE) -C clients/network-manager CC="$(CC)" CFLAGS="$(CFLAGS)" all; \
	fi

t/test_core: t/test_core.c clients/ios/QlinqVPNTunnel/QlinqVpnBridge.c clients/ios/QlinqVPNTunnel/QlinqVpnBridge.h libqlinq-vpn.a $(QLINQ_LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS_COMMON) $(INCLUDES) $(CFLAGS) $(LDFLAGS) -o $@ t/test_core.c clients/ios/QlinqVPNTunnel/QlinqVpnBridge.c libqlinq-vpn.a $(QLINQ_LIB) $(LDFLAGS_SYS)

t/bench_rtp_media: t/bench_rtp_media.c libqlinq-vpn.a $(QLINQ_LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS_COMMON) $(INCLUDES) $(CFLAGS) $(LDFLAGS) -o $@ t/bench_rtp_media.c libqlinq-vpn.a $(QLINQ_LIB) $(LDFLAGS_SYS)

bench-media: t/bench_rtp_media
	./t/bench_rtp_media $(BENCH_ARGS)

ifeq ($(UNAME_S),Linux)
t/test_os: t/test_os.c src/os.o src/packet.o
	$(CC) $(CPPFLAGS) $(CFLAGS_COMMON) $(INCLUDES) $(CFLAGS) $(LDFLAGS) -Wl,--wrap=socket,--wrap=ioctl -o $@ t/test_os.c src/os.o src/packet.o

check: t/test_os
endif

check: all t/test_core t/bench_rtp_media
	./t/test_core
	python3 t/test_cli.py
	@if [ "$(UNAME_S)" = "Linux" ]; then ./t/test_os; fi
	@if [ "$(WITH_NM)" = "1" ]; then \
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
	rm -f qlinq-vpn libqlinq-vpn.a libqlinq-vpn.a.tmp src/*.o src/*.d t/test_core t/bench_rtp_media t/test_os .build-config .build-config.tmp
	@if [ -f clients/network-manager/Makefile ]; then $(MAKE) -C clients/network-manager clean; fi

-include $(CORE_OBJS:.o=.d) src/main.d

FORCE:
.PHONY: all bootstrap-deps nm-client check check-sanitize bench-media indent install clean FORCE
