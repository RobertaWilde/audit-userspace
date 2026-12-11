# Makefile.am for the auditchain multi-node audit chain utility.

SUBDIRS = test

bin_PROGRAMS = auditchain

AM_CPPFLAGS = -I$(srcdir)
AM_CFLAGS = -D_GNU_SOURCE -std=gnu11 -Wall -Wextra \
	-Wno-unused-parameter ${WFLAGS}

auditchain_SOURCES = auditchain-cli.c auditchain-chain.c \
	auditchain-merge.c auditchain-sha256.c
auditchain_LDADD = -lpthread
noinst_HEADERS = auditchain.h auditchain-sha256.h

man_MANS = auditchain.1
EXTRA_DIST = auditchain.1 README.md
