/* Primitive headers before the ABE umbrella, in C and C++. */
#include "hybrid_pq_cp_abe/crypto-params.h"
#include "hybrid_pq_cp_abe/composite-signature.h"
#include "hybrid_pq_cp_abe/user-profile.h"
#include "hybrid_pq_cp_abe/aes-gcm.h"
#include "hybrid_pq_cp_abe/ml-kem.h"
#include "hybrid_pq_cp_abe/ml-dsa.h"
#include "hybrid_pq_cp_abe/api.h"
#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"
#include "hybrid_pq_cp_abe/composite-signature.h"

int check_public_headers(void) {
    HCPABECompositeKey *key = 0;
    HCPABESignatureKey *generic = key;
    (void)generic;
    return HCPABE_COMPOSITE_MLDSA87_ED448 == 2 &&
           HCPABE_COMPOSITE_MLDSA87_ECDSA_P384 == 3 &&
           HCPABE_SIGNATURE_MLDSA87 == 87;
}
