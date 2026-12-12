# Makefile.am -- indexed audit log archive utility and tests

CONFIG_CLEAN_FILES = *.loT *.rej *.orig

AM_CPPFLAGS = -I$(top_srcdir) -I$(top_builddir) -I$(srcdir)
AM_CFLAGS = -D_GNU_SOURCE -Wno-pointer-sign ${WFLAGS}

bin_PROGRAMS = audit-archive
check_PROGRAMS = audit-archive-test
TESTS = audit-archive-test
man_MANS = audit-archive.8

noinst_HEADERS = audit_archive.h audit_archive_internal.h
EXTRA_DIST = README.md VERIFICATION.md run_checks.sh $(man_MANS)

audit_archive_SOURCES = audit_archive_cli.c audit_archive.c \
	audit_archive_reader.c audit_archive_sha256.c
audit_archive_LDADD = -lpthread

audit_archive_test_SOURCES = test/audit_archive_test.c \
	audit_archive.c audit_archive_reader.c audit_archive_sha256.c
audit_archive_test_LDADD = -lpthread

if HAVE_ZLIB
audit_archive_CPPFLAGS = $(AM_CPPFLAGS) $(ZLIB_CFLAGS)
audit_archive_LDADD += $(ZLIB_LIBS)
audit_archive_test_CPPFLAGS = $(AM_CPPFLAGS) $(ZLIB_CFLAGS)
audit_archive_test_LDADD += $(ZLIB_LIBS)
endif
