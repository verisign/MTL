# MTL SCHEMES
The following signature schemes are supported by this library:

## Supported algorithm strings
* MTL-ML-DSA-44
* MTL-ML-DSA-65
* MTL-ML-DSA-87
* MTL-SLH-DSA-SHAKE-128s

## Definitions
Signature schemes are defined in the src/mtllib_schemes.h header file.

## Adding new signature schemes
Adding new signature schemes requires these steps
1. Create the appropriate implementations of the hash_leaf, and hash_int functions.
2. Update the src/mtllib_schemes.h to include the new signature scheme identifiers and properties.
3. Update the src/mtllib_util.c if needed to define new hash algorithm schemes.
4. Update the src/mtllib_util.c if needed to define new underlying signature library bindings.