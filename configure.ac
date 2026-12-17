AM_CFLAGS="-Wall -O0 -g"

AC_INIT([mtllib], [1.3.3], [jsharvey@verisign.com])
AC_CONFIG_SRCDIR([src])
AC_CONFIG_HEADERS([mtllib_config.h])
AM_INIT_AUTOMAKE([-Wall -Werror foreign])
AC_CONFIG_MACRO_DIR([m4])
m4_ifdef([AM_PROG_AR], [AM_PROG_AR])
AC_ENABLE_SHARED(yes)
LT_INIT

AC_HEADER_STDC
AC_HEADER_DIRENT
AC_CHECK_HEADERS([stdlib.h stdio.h libintl.h locale.h])
AC_SEARCH_LIBS([EVP_MD_CTX_new], [crypto], ,[AC_MSG_ERROR(an acceptable version of libcrypto was not found)])
AC_SEARCH_LIBS([log10], [m] ,[], AC_MSG_ERROR([libdmtx requires libm]))

# The SHAKE schemes used in MTL are based on cSHAKE, added in OpenSSL 4.0.0 or greater.
# Check that an acceptable version is available.
AC_MSG_CHECKING([for OpenSSL 4.0 or greater for cSHAKE support])
AC_COMPILE_IFELSE([AC_LANG_PROGRAM([[#include <openssl/opensslv.h>
#if OPENSSL_VERSION_MAJOR < 4
# error cSHAKE needs OpenSSL 4.0 or greater
#endif]], [])],
    [AC_MSG_RESULT([yes])],
    [AC_MSG_RESULT([no])
     AC_MSG_ERROR([OpenSSL 4.0 or greater required for cSHAKE])])

# Check size of data types in order to use __builtin functions with uint32_t/uint64_t
AC_CHECK_SIZEOF([int])
AC_CHECK_SIZEOF([long])
AC_CHECK_SIZEOF([long long])

if test "${CFLAGS+set}" == set; then
    dnl Remove this or change this to non-debug default before release
    CFLAGS="-fPIC -Wall -Wextra -g -O0"
fi
AC_PROG_CC
dnl AC_PROG_RANLIB
AM_PROG_CC_C_O

AC_ARG_ENABLE([openssl-provider],
    [AS_HELP_STRING([--disable-openssl-provider],
        [Disable building the MTL OpenSSL provider module])],
    [enable_openssl_provider=$enableval],
    [enable_openssl_provider=yes])

AM_CONDITIONAL([BUILD_OSSL_PROVIDER], [test "x$enable_openssl_provider" = "xyes"])
# Allow manual override via ./configure --with-modulesdir=/path/to/dir
AC_ARG_WITH([modulesdir],
  [AS_HELP_STRING([--with-modulesdir=DIR],
    [Directory where OpenSSL provider modules are installed])],
  [OSSL_MODULESDIR="$withval"],
  [OSSL_MODULESDIR=""])

# If not specified manually, query pkg-config for libcrypto's modulesdir
AS_IF([test "x$OSSL_MODULESDIR" = "x"], [
  PKG_CHECK_VAR([OSSL_MODULESDIR], [libcrypto], [modulesdir], [], [
    # Fallback if modulesdir is missing from libcrypto.pc (e.g. OpenSSL < 3.0)
    PKG_CHECK_VAR([OSSL_LIBDIR], [libcrypto], [libdir], [
      OSSL_MODULESDIR="$OSSL_LIBDIR/ossl-modules"
    ], [
      OSSL_MODULESDIR="$libdir/ossl-modules"
    ])
  ])
])

AC_SUBST([OSSL_MODULESDIR])
AC_SUBST([OQS_LIBS])

AC_CONFIG_FILES([Makefile src/Makefile test/Makefile examples/Makefile provider/Makefile])
AC_OUTPUT()
