.DEFAULT_GOAL := all

CC ?= gcc
ROOT_DIR := ../..
QLINQ_LIB := $(ROOT_DIR)/deps/qlinq/libqlinq.a
QLINQ_VPN_LIB := $(ROOT_DIR)/libqlinq-vpn.a

GIO_CFLAGS := $(shell pkg-config --cflags gio-2.0 gio-unix-2.0)
GIO_LIBS := $(shell pkg-config --libs gio-2.0 gio-unix-2.0)
OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
OPENSSL_LIBS := $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)

CFLAGS ?= -O2
CFLAGS_COMMON := -Wall -Wextra -Wvla -std=c11 -g -D_GNU_SOURCE -D_DEFAULT_SOURCE
INCLUDES := -I$(ROOT_DIR)/include -I$(ROOT_DIR)/src $(OPENSSL_CFLAGS)
LDFLAGS_BASE := -lpthread -lrt -ldl -lm $(OPENSSL_LIBS)

all: nm-qlinq-vpn-service qlinq-vpn-nm

$(QLINQ_VPN_LIB):
	$(MAKE) -C $(ROOT_DIR) libqlinq-vpn.a

nm-qlinq-vpn-service: src/nm_qlinq_vpn_service.c $(QLINQ_VPN_LIB) $(QLINQ_LIB)
	$(CC) $(CFLAGS_COMMON) $(INCLUDES) $(GIO_CFLAGS) $(CFLAGS) \
		-o $@ src/nm_qlinq_vpn_service.c $(QLINQ_VPN_LIB) $(QLINQ_LIB) $(GIO_LIBS) $(LDFLAGS_BASE)

qlinq-vpn-nm: src/qlinq_vpn_nm.c $(QLINQ_VPN_LIB) $(QLINQ_LIB)
	$(CC) $(CFLAGS_COMMON) $(INCLUDES) $(GIO_CFLAGS) $(CFLAGS) \
		-o $@ src/qlinq_vpn_nm.c $(QLINQ_VPN_LIB) $(QLINQ_LIB) $(GIO_LIBS) $(LDFLAGS_BASE)

check: all
	python3 t/test_nm_plugin.py

indent:
	clang-format -style=file -i src/nm_qlinq_vpn_service.c src/qlinq_vpn_nm.c

PREFIX ?= /usr
LIBEXECDIR ?= $(PREFIX)/libexec
NM_VPN_DIR ?= /usr/lib/NetworkManager/VPN
DBUS_SYS_DIR ?= /usr/share/dbus-1/system.d
DESTDIR ?=

install: all
	install -d $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(LIBEXECDIR) $(DESTDIR)$(NM_VPN_DIR) $(DESTDIR)$(DBUS_SYS_DIR)
	install -m 755 qlinq-vpn-nm $(DESTDIR)$(PREFIX)/bin/qlinq-vpn-nm
	install -m 755 nm-qlinq-vpn-service $(DESTDIR)$(LIBEXECDIR)/nm-qlinq-vpn-service
	sed 's|/usr/libexec/nm-qlinq-vpn-service|$(LIBEXECDIR)/nm-qlinq-vpn-service|' packaging/nm-qlinq-vpn-service.name > $(DESTDIR)$(NM_VPN_DIR)/nm-qlinq-vpn-service.name
	chmod 644 $(DESTDIR)$(NM_VPN_DIR)/nm-qlinq-vpn-service.name
	install -m 644 packaging/nm-qlinq-vpn-service.conf $(DESTDIR)$(DBUS_SYS_DIR)/nm-qlinq-vpn-service.conf

clean:
	rm -f nm-qlinq-vpn-service qlinq-vpn-nm

.PHONY: all check indent install clean
