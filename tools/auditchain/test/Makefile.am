# Makefile.am for auditchain self-tests.

AM_CPPFLAGS = -I$(srcdir)/..
AM_CFLAGS = -D_GNU_SOURCE -std=gnu11 -Wall -Wextra \
	-Wno-unused-parameter ${WFLAGS}

check_PROGRAMS = auditchain_test
TESTS = auditchain_test auditchain_integration.sh

auditchain_test_SOURCES = auditchain_test.c \
	../auditchain-chain.c \
	../auditchain-merge.c \
	../auditchain-sha256.c
auditchain_test_LDADD = -lpthread

dist_check_SCRIPTS = auditchain_integration.sh auditchain_perf.sh
EXTRA_DIST = auditchain_integration.sh auditchain_perf.sh

TESTS_ENVIRONMENT = AUDITCHAIN_BIN='$(abs_builddir)/../auditchain'
