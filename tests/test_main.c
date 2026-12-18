#include "test_util.h"

#include <stdio.h>

typedef struct
{
    const char *name;
    int (*fn)(void);
} test_case;

int main(void)
{
    static const test_case tests[] = {{"sha256", test_sha256},
                                      {"scrypt", test_scrypt},
                                      {"chacha20poly1305", test_chacha},
                                      {"bip39", test_bip39},
                                      {"dice", test_dice},
                                      {"quality", test_quality},
                                      {"progress_file", test_progress},
                                      {"encrypted_export", test_encrypted_export},
                                      {"secure_file", test_secure_file},
                                      {"blocklist", test_blocklist},
                                      {"hex", test_hex},
                                      {"app", test_app}};
    size_t i;
    int failed = 0;

    for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++)
    {
        int rc;
        printf("RUN  %s\n", tests[i].name);
        fflush(stdout);
        rc = tests[i].fn();
        if (rc == 0)
        {
            printf("PASS %s\n", tests[i].name);
        }
        else
        {
            printf("FAIL %s\n", tests[i].name);
            failed++;
        }
    }

    if (failed != 0)
    {
        printf("%d test group(s) failed\n", failed);
        return 1;
    }
    printf("All tests passed\n");
    return 0;
}
