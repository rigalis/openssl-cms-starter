OPENSSL_DIR ?= /usr
OPENSSL_LIBDIR ?= $(OPENSSL_DIR)/lib
CC ?= cc
CFLAGS ?= -g -O1 -fsanitize=address -fno-omit-frame-pointer
INPUT ?= encDataWithTooLongIV.pem

all: cms_harness

cms_harness: harness.c
	$(CC) -I$(OPENSSL_DIR)/include $(CFLAGS) harness.c -o $@ -L$(OPENSSL_LIBDIR) -Wl,-rpath,$(OPENSSL_LIBDIR) -lcrypto -ldl -pthread

run: cms_harness
	./cms_harness $(INPUT)

clean:
	rm -f cms_harness

.PHONY: all run clean
