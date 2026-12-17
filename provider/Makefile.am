AUTOMAKE_OPTIONS = subdir-objects

EXTRA_DIST = README.md

if BUILD_OSSL_PROVIDER

ossl_modulesdir = $(OSSL_MODULESDIR)
ossl_modules_LTLIBRARIES = mtl.la

mtl_la_SOURCES = mtl_provider.c \
    ../src/mtl.c ../src/mtllib.c ../src/mtllib_util.c ../src/mtl_abstract.c \
    ../src/mtl_node_set.c ../src/mtl_util.c ../src/mtl_buffer.c \
    ../src/mtllib_buffer.c ../src/mtl_hash.c
mtl_la_CFLAGS = -I$(top_srcdir)/src -I$(top_builddir)
mtl_la_LDFLAGS = -module -avoid-version -shared \
    -export-symbols-reged '^OSSL_provider_init$$'

pkginclude_HEADERS = mtl_params.h

check_PROGRAMS = test_mtl_provider
test_mtl_provider_SOURCES = test_mtl_provider.c
test_mtl_provider_CFLAGS = -I$(top_srcdir)/src -I$(top_builddir)
test_mtl_provider_LDADD = $(top_builddir)/src/libmtlslib.la
TESTS = test_mtl_provider
AM_TESTS_ENVIRONMENT = OPENSSL_MODULES='$(abs_buidldir)/.libs'; export OPENSSL_MODULES;    

endif BUILD_OSSL_PROVIDER