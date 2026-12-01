// SPDX-License-Identifier: Apache-2.0
package authority

import (
	"context"
	signing "github.com/WanThinnn/Hybrid-PQ-CP-ABE/plugins/vault/vault-plugin-abe/plugin/signatures"
	"github.com/WanThinnn/Hybrid-PQ-CP-ABE/plugins/vault/vault-plugin-abe/plugin/signatures/native"
	"github.com/hashicorp/vault/sdk/logical"
)

func validSigningAlgorithm(a int) bool { return native.ValidAlgorithm(a) }
func generateSigningIdentity(s *authorityState, a int) error {
	secret, pk, err := native.Identity(a)
	if err != nil {
		return err
	}
	s.SigningKey, s.SigningPublic, s.SigningAlgorithm = secret, pk, a
	return nil
}

// Keep the authority read lock and decoded secrets alive only during the call.
func (b *abeBackend) withSigningAuthority(ctx context.Context, req *logical.Request, use func(signing.Authority) (*logical.Response, error)) (*logical.Response, error) {
	b.authorityMu.RLock()
	defer b.authorityMu.RUnlock()
	state, err := loadAuthority(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if state == nil {
		return use(signing.Authority{})
	}
	defer state.clearSecrets()
	return use(signing.Authority{Scheme: state.Scheme, Master: state.MSK, Secret: state.SigningKey,
		LegacyPublic: state.PQCPublic, LegacySecret: state.PQCSecret, LegacyParameter: state.PQCParameter})
}
