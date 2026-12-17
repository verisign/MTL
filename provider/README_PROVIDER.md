# MTL Openssl 4.1+ Provider
This is a provider implemented in OpenSSL 4.1+ that allows for verification of MTL signatures with in OpenSSL.

## Building
To enable the provider use ```--enable-openssl-provider``` with ./configure and the provider will be enabled and built if the appropriate OpenSSL dependencies can be found

## Example Usage
Running ```make check``` will run the unit tests and the test_mtl_provider which will iterate over several algorithm types and test the features.

test_mtl_provider.c is available in the provider directory and the lines around 230-255 show examples of verifiying signatures successfully and getting the properties back from that verification. The function ```mtl_prov_test_do_verify``` does the work on those lines and shows how to use the OpenSSL provider API calls.


## APIS
### Key Management 
#### Get Parameters
OpenSSL Key Length Parameter (OSSL_PKEY_PARAM_BITS)
: Cryptographic bit length specific to the key's cryptosystem (such as modulus bit size for RSA, or public key bit size for post-quantum schemes like ML-DSA and SLH-DSA)

OpenSSL Key Strength Parameter (OSSL_PKEY_PARAM_SECURITY_BITS)
: The value represents the key's equivalent symmetric security strength as defined by NIST levels

OpenSSL Public Key Parameter (OSSL_PKEY_PARAM_PUB_KEY)
: The public key value for the key

MTL SID Parameter (MTL_PARAM_SID)
: The SID value for the key

MTL Algorithm Parameter (MTL_PARAM_ALGORITHM)
: Algorithm Name String

#### Set Parameters
None

#### Key Import Types
OpenSSL Public Key Parameter (OSSL_PKEY_PARAM_PUB_KEY)
: The public key value 

MTL Type SID Parameter (MTL_PARAM_SID)
: The SID value for the key

### Signatures
#### Get Parameters
MTL Sig Kind (MTL_PARAM_SIG_KIND)
: Type of signature that was verified (full or condensed)

MTL Parameter Condensed Signature Length (MTL_PARAM_CONDENSED_LEN):
: Length of the condensed signature 

MTL Parameter Leaf Index (MTL_PARAM_LEAF_INDEX)
: Leaf index that this signature references

MTL Parameter Ladder Source (MTL_PARAM_LADDER_SOURCE)
: Parameter that indicates what ladder was used to validate the signature (the one embedded in the full signature or the one provided by the set parameter)

MTL Parameter Last Status (MTL_PARAM_LAST_STATUS)
: The MTL status for the last operation

MTL Parameter Ladder (MTL_PARAM_LADDER)
: The MTL ladder that was either passed in or verified and used to validate the signature

MTL Parameter Ladder Len (MTL_PARAM_LADDER_LENGTH)
: The length of the MTL ladder in the MTL Parameter Ladder


#### Set Parameters
MTL Ladder (MTL_PARAM_LADDER)
: A stored/cached ladder to use for verification (required for a condensed signature)

OpenSSL Context String (OSSL_SIGNATURE_PARAM_CONTEXT_STRING)
: A macro for passing context strings into signatures for domain separation.  It allows adding a context but is not needed for [https://datatracker.ietf.org/doc/html/draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07]

OpenSSL Signature Param (OSSL_SIGNATURE_PARAM_SIGNATURE)
: A macro for passing in a cryptographic signature buffer into the provider context.

### Provider Parameters
OpenSSL Provider Name (OSSL_PROV_PARAM_NAME)
: The MTL Verification Provider String representing the MTL provider

OpenSSL Provider Version (OSSL_PROV_PARAM_VERSION)
: The MTL Verification Provider Version Number

OpenSSL Build Information (OSSL_PROV_PARAM_BUILDINFO)
: The build version of the provider (e.g. 1.3.2)

OpenSSL Provider Status (OSSL_PROV_PARAM_STATUS)
: Status value for the health of the provider (which is 1 for nromal, 0 for error state)
