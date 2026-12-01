// SPDX-License-Identifier: Apache-2.0
export const Scheme = Object.freeze({ AC17: 0, TKN20: 1, COVERCRYPT: 2 });
export const DocumentFormat = Object.freeze({ PDF: 1 });
export const RevocationStatus = Object.freeze({ UNKNOWN: 0, GOOD: 1, REVOKED: 2 });
export const KemMode = Object.freeze({ CLASSIC: 0, POST_QUANTUM: 1, HYBRIDIZED: 2 });
export const MlDsaParameterSet = Object.freeze({ ML_DSA_44: 44, ML_DSA_65: 65, ML_DSA_87: 87 });
export const MlKemParameterSet = Object.freeze({ ML_KEM_512: 512, ML_KEM_768: 768, ML_KEM_1024: 1024 });

export const SignatureAlgorithm = Object.freeze({
  ML_DSA_44_ED25519: 0, ML_DSA_65_ED25519: 1, ML_DSA_87_ED448: 2, ML_DSA_87_ECDSA_P384: 3,
  ML_DSA_44: 44, ML_DSA_65: 65, ML_DSA_87: 87,
});
