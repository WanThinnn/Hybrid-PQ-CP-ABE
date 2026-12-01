// SPDX-License-Identifier: Apache-2.0
package authority

/*
#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"
#include <stdlib.h>
*/
import "C"
import (
	"context"
	"encoding/json"
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	"strings"
	"unsafe"
)

func pathAddAttribute(b *abeBackend) *framework.Path {
	return &framework.Path{Pattern: "add_attribute", Fields: map[string]*framework.FieldSchema{
		"dimension": {Type: framework.TypeString, Required: true}, "attribute": {Type: framework.TypeString, Required: true}, "after": {Type: framework.TypeString},
	}, Operations: map[logical.Operation]framework.OperationHandler{logical.UpdateOperation: &framework.PathOperation{Callback: b.pathAddAttributeWrite}}, HelpSynopsis: "Grow an existing CoverCrypt dimension without replacing the authority."}
}
func (b *abeBackend) pathAddAttributeWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	b.authorityMu.Lock()
	defer b.authorityMu.Unlock()
	s, e := loadAuthority(ctx, req.Storage)
	if e != nil {
		return nil, e
	}
	if s == nil || s.Scheme != "covercrypt" || len(s.Config) == 0 {
		return logical.ErrorResponse("requires JSON-configured CoverCrypt authority"), nil
	}
	defer clear(s.MSK)
	defer clear(s.PQCSecret)
	defer clear(s.SigningKey)
	dimension, attribute, after := d.Get("dimension").(string), d.Get("attribute").(string), d.Get("after").(string)
	if dimension == "" || attribute == "" || strings.ContainsRune(dimension+attribute+after, 0) {
		return logical.ErrorResponse("invalid dimension or attribute"), nil
	}
	mode, modeErr := covercryptMode(s.Mode)
	if modeErr != nil {
		return logical.ErrorResponse(modeErr.Error()), nil
	}
	var config map[string]json.RawMessage
	if e = json.Unmarshal(s.Config, &config); e != nil {
		return nil, e
	}
	var dimensions []map[string]json.RawMessage
	if e = json.Unmarshal(config["dimensions"], &dimensions); e != nil {
		return nil, e
	}
	found := false
	for _, item := range dimensions {
		var name string
		_ = json.Unmarshal(item["name"], &name)
		if name != dimension {
			continue
		}
		var attrs []string
		if e = json.Unmarshal(item["attributes"], &attrs); e != nil {
			return logical.ErrorResponse("unsupported attributes configuration"), nil
		}
		index := len(attrs)
		for i, a := range attrs {
			if a == attribute {
				return logical.ErrorResponse("duplicate attribute"), nil
			}
			if after != "" && a == after {
				index = i + 1
			}
		}
		if after != "" {
			present := false
			for _, a := range attrs {
				if a == after {
					present = true
				}
			}
			if !present {
				return logical.ErrorResponse("after attribute missing"), nil
			}
		}
		attrs = append(attrs, "")
		copy(attrs[index+1:], attrs[index:])
		attrs[index] = attribute
		item["attributes"], _ = json.Marshal(attrs)
		found = true
		break
	}
	if !found {
		return logical.ErrorResponse("dimension missing"), nil
	}
	config["dimensions"], _ = json.Marshal(dimensions)
	updated, e := json.Marshal(config)
	if e != nil {
		return nil, e
	}
	master := C.CBytes(s.MSK)
	defer func() { clear(unsafe.Slice((*byte)(master), len(s.MSK))); C.free(master) }()
	cd, ca := C.CString(dimension), C.CString(attribute)
	defer C.free(unsafe.Pointer(cd))
	defer C.free(unsafe.Pointer(ca))
	var position *C.char
	if after != "" {
		position = C.CString(after)
		defer C.free(unsafe.Pointer(position))
	}
	var pk, msk *C.uchar
	var pn, mn C.size_t
	defer func() {
		if msk != nil {
			clear(unsafe.Slice((*byte)(unsafe.Pointer(msk)), int(mn)))
		}
		FreeCBytes(msk)
		FreeCBytes(pk)
	}()
	code := C.hybrid_cpabe_covercrypt_add_attributeBuffer_with_mode((*C.uchar)(master), C.size_t(len(s.MSK)), cd, ca, position, mode, &pk, &pn, &msk, &mn)
	if code != 0 {
		return logical.ErrorResponse(nativeError("add_attribute", code).Error()), nil
	}
	next := *s
	next.Revision++
	next.Config = updated
	next.PK = C.GoBytes(unsafe.Pointer(pk), C.int(pn))
	next.MSK = C.GoBytes(unsafe.Pointer(msk), C.int(mn))
	defer clear(next.MSK)
	if e = saveAuthority(ctx, req.Storage, &next); e != nil {
		return nil, e
	}
	return next.publicResponse(), nil
}
