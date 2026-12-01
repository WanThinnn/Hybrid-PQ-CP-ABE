// SPDX-License-Identifier: Apache-2.0
// Package abe preserves the plugin entry point; routes/storage live in authority.
package abe

import (
	"context"
	"github.com/WanThinnn/Hybrid-PQ-CP-ABE/plugins/vault/vault-plugin-abe/plugin/authority"
	"github.com/hashicorp/vault/sdk/logical"
)

func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	return authority.Factory(ctx, conf)
}
