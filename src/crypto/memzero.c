#include "crypto/memzero.h"

#include <string.h>

#if defined(__linux__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#include <sys/mman.h>
#endif

#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
#define HAVE_EXPLICIT_BZERO 1
#endif

void secure_zero(void *ptr, size_t len)
{
    if (ptr == NULL || len == 0)
    {
        return;
    }

#ifdef HAVE_EXPLICIT_BZERO
    explicit_bzero(ptr, len);
#else
    /*
     * Calling memset through a volatile function pointer prevents the
     * compiler from removing a wipe of memory that is about to be freed.
     */
    static void *(*const volatile memset_ptr)(void *, int, size_t) = memset;
    memset_ptr(ptr, 0, len);
#endif
}

int secure_lock(void *ptr, size_t len)
{
    if (ptr == NULL || len == 0)
    {
        return -1;
    }
#if defined(__linux__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    return mlock(ptr, len);
#else
    (void)ptr;
    (void)len;
    return -1;
#endif
}

void secure_unlock(void *ptr, size_t len)
{
    if (ptr == NULL || len == 0)
    {
        return;
    }
#if defined(__linux__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    (void)munlock(ptr, len);
#else
    (void)ptr;
    (void)len;
#endif
}
