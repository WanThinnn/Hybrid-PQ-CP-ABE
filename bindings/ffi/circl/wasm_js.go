// SPDX-License-Identifier: Apache-2.0
//go:build js && wasm

package main

import (
	"regexp"
	"strings"
	"syscall/js"

	"github.com/cloudflare/circl/abe/cpabe/tkn20"
	"github.com/cloudflare/circl/sign/ed448"
)

func jsBytes(v js.Value) []byte {
	size := v.Get("byteLength").Int()
	if size < 0 || size > 256*1024*1024 {
		panic("WASM input exceeds SDK buffer limit")
	}
	b := make([]byte, size)
	js.CopyBytesToGo(b, v)
	return b
}

func jsResult(values ...[]byte) interface{} {
	result := js.Global().Get("Array").New(len(values))
	for i, value := range values {
		if len(value) > 256*1024*1024 {
			panic("WASM output exceeds SDK buffer limit")
		}
		array := js.Global().Get("Uint8Array").New(len(value))
		js.CopyBytesToJS(array, value)
		result.SetIndex(i, array)
	}
	return result
}

func callCIRCL(_ js.Value, args []js.Value) (result interface{}) {
	defer func() {
		if recover() != nil {
			result = nil
		}
	}()
	switch args[0].Int() {
	case 7:
		encoded := jsBytes(args[1])
		defer clear(encoded)
		parameter := 0
		switch args[2].String() {
		case "44":
			parameter = 44
		case "65":
			parameter = 65
		case "87":
			parameter = 87
		}
		pk, sk, err := mldsaKey(parameter, encoded)
		defer clear(sk)
		if err != nil {
			return nil
		}
		return jsResult(pk, sk)
	case 4:
		seed := jsBytes(args[1])
		defer clear(seed)
		if len(seed) != ed448.SeedSize {
			return nil
		}
		private := ed448.NewKeyFromSeed(seed)
		defer clear(private)
		return jsResult(private[ed448.SeedSize:])
	case 5:
		seed, message := jsBytes(args[1]), jsBytes(args[3])
		defer clear(seed)
		if len(seed) != ed448.SeedSize || len(message) > 1024 {
			return nil
		}
		private := ed448.NewKeyFromSeed(seed)
		defer clear(private)
		return jsResult(ed448.Sign(private, message, ""))
	case 6:
		public, encoded := jsBytes(args[1]), jsBytes(args[3])
		if len(public) != ed448.PublicKeySize || len(encoded) < ed448.SignatureSize || len(encoded) > 1024+ed448.SignatureSize {
			return nil
		}
		if !ed448.Verify(public, encoded[ed448.SignatureSize:], encoded[:ed448.SignatureSize], "") {
			return nil
		}
		return jsResult([]byte{1})
	case 0:
		pk, msk, err := tkn20.Setup(nil)
		if err != nil {
			return nil
		}
		p, err := pk.MarshalBinary()
		if err != nil {
			return nil
		}
		m, err := msk.MarshalBinary()
		if err != nil {
			return nil
		}
		return jsResult(p, m)
	case 1:
		var msk tkn20.SystemSecretKey
		if msk.UnmarshalBinary(jsBytes(args[1])) != nil {
			return nil
		}
		attributes := make(map[string]string)
		if text := args[2].String(); text != "" {
			for _, pair := range strings.Split(text, ",") {
				kv := strings.SplitN(pair, ":", 2)
				value := ""
				if len(kv) == 2 {
					value = strings.TrimSpace(kv[1])
				}
				attributes[strings.TrimSpace(kv[0])] = value
			}
		}
		var attrs tkn20.Attributes
		attrs.FromMap(attributes)
		key, err := msk.KeyGen(nil, attrs)
		if err != nil {
			return nil
		}
		data, err := key.MarshalBinary()
		if err != nil {
			return nil
		}
		return jsResult(data)
	case 2:
		var pk tkn20.PublicKey
		if pk.UnmarshalBinary(jsBytes(args[1])) != nil {
			return nil
		}
		var policy tkn20.Policy
		re := regexp.MustCompile(`\b(AND|OR|NOT)\b`)
		text := re.ReplaceAllStringFunc(args[2].String(), strings.ToLower)
		if policy.FromString(text) != nil {
			return nil
		}
		data, err := pk.Encrypt(nil, policy, jsBytes(args[3]))
		if err != nil {
			return nil
		}
		return jsResult(data)
	case 3:
		var key tkn20.AttributeKey
		if key.UnmarshalBinary(jsBytes(args[1])) != nil {
			return nil
		}
		data, err := key.Decrypt(jsBytes(args[3]))
		if err != nil {
			return nil
		}
		return jsResult(data)
	}
	return nil
}

func main() {
	callback := js.FuncOf(callCIRCL)
	js.Global().Set("__hybridCIRCL", callback)
	js.Global().Set("__hybridTKN20", callback) // v6.1 WASM compatibility alias
	select {}
}
