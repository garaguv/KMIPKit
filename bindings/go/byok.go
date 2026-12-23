package kmipkit

// Taking a key of the KMS to a cloud (bring your own key). docs/byok.md has the
// commands of each cloud before and after, what a KMS has to support, and what
// does not work.

/*
#include <stdlib.h>
#include "shim.h"
*/
import "C"

// Cloud is the cloud a key is wrapped for by [BYOKWrap].
type Cloud uint32

// The clouds.
const (
	// CloudAWS is AWS KMS: the encrypted key material of
	// aws kms import-key-material.
	CloudAWS Cloud = C.KMIP_CLOUD_AWS
	// CloudAzure is Azure Key Vault and Managed HSM: the key transfer blob of
	// az keyvault key import --byok-file.
	CloudAzure Cloud = C.KMIP_CLOUD_AZURE
	// CloudGoogle is Google Cloud KMS: the wrapped key of
	// gcloud kms keys versions import.
	CloudGoogle Cloud = C.KMIP_CLOUD_GOOGLE
)

// BYOKWrap has the KMS wrap key (its Unique Identifier) for cloud
// (kmip_byok_wrap in C), and gives the bytes of the file the cloud imports. The
// key is never in clear here.
//
// wrappingKey is the public key the cloud gave, in PEM or DER. kekID is its
// identifier in Azure (kid), with its version, and "" for the others.
//
// What it makes in the KMS it destroys at the end, also after an error; key is
// not changed. It fails with StatusConfiguration if the cloud does not import
// that key or wrappingKey is not one of it, and nothing was made; with
// StatusServer if the KMS refused, and the hint says what it lacks; and with
// StatusInvalidResponse if it did not wrap the key as it was asked. From 1.3.0
// on; with a kmipkit_c older than that, it fails with StatusConfiguration.
func BYOKWrap(client *Client, key string, cloud Cloud, wrappingKey []byte, kekID string) ([]byte, error) {
	if C.kmipkit_go_byok_present() == 0 {
		return nil, &Error{
			Kind:           StatusConfiguration,
			Message:        libraryPrefix + "the C library does not wrap keys for a cloud: it is older than kmipkit_c 1.3.0",
			NothingWasSent: true,
		}
	}
	if client == nil {
		return nil, argumentError("no client")
	}
	var wrapped []byte
	err := client.with(func(c *C.kmip_client) error {
		a := newArena()
		defer a.free()
		named, kek := a.cText(key), a.cTextOrNil(kekID)
		public, length := a.cBytes(wrappingKey)
		if a.err != nil {
			return a.err
		}
		out := newBuffer()
		var failure *C.kmip_error
		if status := C.kmipkit_go_byok_wrap(c, named, C.uint32_t(cloud), public, length, kek, &out, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		wrapped = takeBuffer(&out)
		return nil
	})
	return wrapped, err
}
