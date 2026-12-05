// SPDX-License-Identifier: Apache-2.0
#include <hybrid_pq_cp_abe/hybrid-pq-cp-abe.h>
#include <hybrid_pq_cp_abe/cpabe-scheme.h>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <stdexcept>
#ifdef _WIN32
#include <windows.h>
#endif

static void environment(const char *name, const char *value) {
#ifdef _MSC_VER
    if (_putenv_s(name, value ? value : "")) throw std::runtime_error("environment update failed");
#else
    if (value ? setenv(name, value, 1) : unsetenv(name)) throw std::runtime_error("environment update failed");
#endif
}
static void setup(int expected) {
    unsigned char *pk = nullptr, *msk = nullptr;
    size_t pk_size = 0, msk_size = 0;
    int result = covercrypt_setupBuffer(&pk, &pk_size, &msk, &msk_size);
    bool valid = result == expected && (expected == 0 ? pk && msk && pk_size && msk_size
                                                     : !pk && !msk && !pk_size && !msk_size);
    freeBuffer(pk); freeBuffer(msk);
    if (!valid) throw std::runtime_error("CoverCrypt environment contract failed");
}
int main(int argc, char **argv) {
    if (argc < 2 || argc > 3) return 2;
    std::ofstream config(argv[1]);
    config << "{\"dimensions\":[{\"name\":\"Department\",\"attributes\":[\"IT\",\"HR\"]}]}";
    config.close();
    try {
        environment("HCPABE_COVERCRYPT_CONFIG", nullptr); setup(HCPABE_ERR_INVALID_PARAM);
        environment("HCPABE_COVERCRYPT_CONFIG", "missing-synthetic-covercrypt-config.json"); setup(HCPABE_ERR_FILE_NOT_FOUND);
        environment("HCPABE_COVERCRYPT_CONFIG", argv[1]);
        environment("HCPABE_COVERCRYPT_MODE", "invalid"); setup(HCPABE_ERR_INVALID_PARAM);
        environment("HCPABE_COVERCRYPT_MODE", nullptr); setup(HCPABE_SUCCESS);
        environment("HCPABE_COVERCRYPT_MODE", "PoSt_QuAnTuM"); setup(HCPABE_SUCCESS);
        environment("HCPABE_COVERCRYPT_MODE", "classic"); setup(HCPABE_SUCCESS);
        for (CPABEScheme scheme : {CPABE_SCHEME_AC17, CPABE_SCHEME_TKN20, CPABE_SCHEME_COVERCRYPT}) {
            unsigned char *pk = nullptr, *msk = nullptr;
            size_t p = 0, m = 0;
            int result = hybrid_cpabe_setupBuffer_with_scheme(&pk, &p, &msk, &m, scheme);
            bool valid = result == 0 && pk && msk && p && m;
            freeBuffer(pk); freeBuffer(msk);
            if (!valid) throw std::runtime_error("mixed-runtime setup failed");
        }
#ifdef _WIN32
        PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY policy = {};
        BOOL supported = GetProcessMitigationPolicy(GetCurrentProcess(), ProcessUserShadowStackPolicy, &policy, sizeof(policy));
        if (argc == 3 && (!supported || !policy.EnableUserShadowStack)) throw std::runtime_error("Shadow Stack enforcement not active");
        std::printf("Shadow Stack: query=%d enabled=%d\n", supported != FALSE, supported && policy.EnableUserShadowStack);
#endif
        std::remove(argv[1]);
        std::puts("PASS CoverCrypt environment: missing/config/modes/failure outputs");
        return 0;
    } catch (const std::exception &error) {
        std::remove(argv[1]); std::fprintf(stderr, "%s\n", error.what()); return 1;
    }
}
