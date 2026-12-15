/*
	Copyright (c) 2026, VeriSign, Inc.
	All rights reserved.

	Redistribution and use in source and binary forms, with or without
	modification, are permitted (subject to the limitations in the disclaimer
	below) provided that the following conditions are met:

		* Redistributions of source code must retain the above copyright notice,
		this list of conditions and the following disclaimer.

		* Redistributions in binary form must reproduce the above copyright
		notice, this list of conditions and the following disclaimer in the
		documentation and/or other materials provided with the distribution.

		* Neither the name of the copyright holder nor the names of its
		contributors may be used to endorse or promote products derived from this
		software without specific prior written permission.

	NO EXPRESS OR IMPLIED LICENSES TO ANY PARTY'S PATENT RIGHTS ARE GRANTED BY
	THIS LICENSE. THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND
	CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
	LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
	PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
	CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
	EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
	PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
	BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER
	IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
	ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
	POSSIBILITY OF SUCH DAMAGE.
*/
#include <arpa/inet.h>
#include <math.h>
#include <openssl/hmac.h>
#include <string.h>

#include "mtl_hash.h"
#include "mtl_error.h"

#define BUFFER_APPEND(ptr, offset, data, datalen)  {memcpy(ptr + offset, data, datalen); offset += datalen;}

/** bytepad(encode_string(cstr))
 * \todo update to real fixed customization string once MTL_OID is assigned
 */
#define MTL_FIXED_CSTR_LEN 8
uint8_t MTL_FIXED_CSTR[MTL_FIXED_CSTR_LEN] = {1,6,'M','T','L','O','I','D'};


/*****************************************************************
* cSHA2-X Hash Function - Based on OpenSSL EVP API
* Uses fixed customization string MTL_FIXED_CSTR for cSHA2-X
******************************************************************
 * @param out:     output hash buffer
 * @param in:      Input buffer
 * @param in_len:  Size of the input buffer
 * @param out_len: Desired output size. Also interpreted as security parameter
 * @return MTL_OK on success
 */
MTLSTATUS mtl_hash_sha2(uint8_t * out, const uint8_t * in, size_t in_len, size_t out_len)
{
	EVP_MD *hash_func = NULL;
	EVP_MD_CTX *mdctx = NULL;
	unsigned char hash[EVP_MAX_MD_SIZE];
	size_t blocksize;
	uint8_t* blockpadded_cstr = NULL;

	if ((out == NULL) || (in == NULL) || (in_len == 0) || (out_len == 0)) {
		return MTL_NULL_PTR;
	}
	// Create the SHA instantiation
	switch(out_len) {
		case 16:
			hash_func = (EVP_MD *) EVP_sha256();
			break;
		case 24:
		case 32:
			hash_func = (EVP_MD *) EVP_sha512();
			break;
		default:
			LOG_ERROR("Invalid security parameter");
			return MTL_BAD_PARAM;
	}
	mdctx = EVP_MD_CTX_new();

	// Initalize the digest
	if (1 != EVP_DigestInit_ex(mdctx, hash_func, NULL)) {
		EVP_MD_CTX_free(mdctx);
		LOG_ERROR("Unable to allocate hash function");
		return MTL_ERROR;
	}
	// Add customization string
	blocksize = EVP_MD_block_size(hash_func);
	blockpadded_cstr = calloc(blocksize, 1);
	if (blockpadded_cstr == NULL) {
		EVP_MD_CTX_free(mdctx);
		LOG_ERROR("Unable to add cstr to digest");
		return MTL_RESOURCE_FAIL;
	}
	memcpy(blockpadded_cstr, MTL_FIXED_CSTR, MTL_FIXED_CSTR_LEN);
	if (1 != EVP_DigestUpdate(mdctx, blockpadded_cstr, blocksize)) {
		EVP_MD_CTX_free(mdctx);
		free(blockpadded_cstr);
		LOG_ERROR("Unable to add cstr to digest");
		return MTL_ERROR;
	}
	// Add the data buffer
	if (1 != EVP_DigestUpdate(mdctx, in, in_len)) {
		EVP_MD_CTX_free(mdctx);
		free(blockpadded_cstr);
		LOG_ERROR("Unable to add message to digest");
		return MTL_ERROR;
	}
	// Finalize the digest
	if (1 != EVP_DigestFinal_ex(mdctx, hash, NULL)) {
		free(blockpadded_cstr);
		LOG_ERROR("Unable to finalize digest");
		return MTL_ERROR;
	}
	memcpy(out, hash, out_len);
	free(blockpadded_cstr);

	EVP_MD_CTX_free(mdctx);
	return MTL_OK;
}


/*****************************************************************
* Keccak-f[1600] and cSHAKE128/256 - implemented from NIST SP 800-185.
*
* cSHAKE is called with the empty function-name string N and a caller
* supplied customization string S.  Draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05
* section 5.2 uses S = "MTLLEAF" for leaf nodes and S = "MTLINT" for
* internal nodes.  OpenSSL stable versions do not expose cSHAKE, so the
* sponge is implemented here.
******************************************************************/

static const uint64_t mtl_keccak_rc[24] = {
	0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
	0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
	0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
	0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
	0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
	0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL };
static const int mtl_keccak_rot[5][5] = {
	{0, 36, 3, 41, 18}, {1, 44, 10, 45, 2}, {62, 6, 43, 15, 61},
	{28, 55, 25, 21, 56}, {27, 20, 39, 8, 14} };

static uint64_t mtl_rol64(uint64_t x, int n) {
	n &= 63;
	return n ? ((x << n) | (x >> (64 - n))) : x;
}

static void mtl_keccakf(uint64_t a[25]) {
	int rnd, x, y;
	for (rnd = 0; rnd < 24; rnd++) {
		uint64_t c[5], d[5], b[25];
		for (x = 0; x < 5; x++)
			c[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20];
		for (x = 0; x < 5; x++)
			d[x] = c[(x+4)%5] ^ mtl_rol64(c[(x+1)%5], 1);
		for (x = 0; x < 5; x++)
			for (y = 0; y < 5; y++)
				a[x+5*y] ^= d[x];
		for (x = 0; x < 5; x++)
			for (y = 0; y < 5; y++)
				b[y + 5*((2*x + 3*y) % 5)] = mtl_rol64(a[x+5*y], mtl_keccak_rot[x][y]);
		for (x = 0; x < 5; x++)
			for (y = 0; y < 5; y++)
				a[x+5*y] = b[x+5*y] ^ ((~b[(x+1)%5 + 5*y]) & b[(x+2)%5 + 5*y]);
		a[0] ^= mtl_keccak_rc[rnd];
	}
}

static void mtl_keccak_block(uint64_t st[25], const uint8_t *blk, size_t rate) {
	size_t i;
	for (i = 0; i < rate / 8; i++) {
		uint64_t v = 0;
		int j;
		for (j = 0; j < 8; j++)
			v |= ((uint64_t)blk[8*i + j]) << (8*j);
		st[i] ^= v;
	}
	mtl_keccakf(st);
}

/* left_encode() from NIST SP 800-185: 1-byte length followed by the
 * big-endian value, with the minimum number of value bytes. */
static size_t mtl_left_encode(uint8_t *out, uint64_t x) {
	uint8_t buf[8];
	size_t n = 0, i;
	do { buf[n++] = (uint8_t)(x & 0xff); x >>= 8; } while (x);
	out[0] = (uint8_t)n;
	for (i = 0; i < n; i++)
		out[1+i] = buf[n-1-i];
	return n + 1;
}

/* Absorb bytes into the sponge state.  block[] always holds the current
 * partial block and is zeroed after each permutation so that unused
 * bytes are zero when the block is padded. */
static void mtl_cshake_absorb(uint64_t st[25], uint8_t block[], size_t *fill,
			      size_t rate, const uint8_t *data, size_t len) {
	while (len > 0) {
		size_t take = rate - *fill;
		if (take > len)
			take = len;
		memcpy(block + *fill, data, take);
		*fill += take;
		data += take;
		len -= take;
		if (*fill == rate) {
			mtl_keccak_block(st, block, rate);
			memset(block, 0, rate);
			*fill = 0;
		}
	}
}

/* pad10*1 with the domain separation suffix: 0x04 for cSHAKE, 0x1F for
 * SHAKE (when N and S are both empty). */
static void mtl_cshake_final(uint64_t st[25], uint8_t block[], size_t fill,
			     size_t rate, uint8_t suffix) {
	block[fill] ^= suffix;
	block[rate - 1] ^= 0x80;
	mtl_keccak_block(st, block, rate);
}

static void mtl_cshake_squeeze(uint64_t st[25], uint8_t *out, size_t out_len, size_t rate) {
	size_t off = 0;
	while (off < out_len) {
		size_t take = out_len - off;
		size_t i;
		if (take > rate)
			take = rate;
		for (i = 0; i < take; i++)
			out[off + i] = (uint8_t)((st[i/8] >> (8*(i%8))) & 0xff);
		off += take;
		if (off < out_len)
			mtl_keccakf(st);
	}
}

/* cSHAKE128 for 16-byte output and cSHAKE256 for 24/32-byte output,
 * N = "" and S = custom.  With S = "" this is plain SHAKE (SP 800-185
 * section 3.3).  bytepad() of the prefix may span several rate blocks. */
static MTLSTATUS mtl_cshake(uint8_t *out, size_t out_len, const uint8_t *in,
			    size_t in_len, const char *custom) {
	size_t rate = (out_len == 16) ? 168 : 136;
	size_t slen = strlen(custom);
	uint64_t st[25];
	uint8_t block[168];
	uint8_t enc[24];
	size_t fill = 0, enclen;

	memset(st, 0, sizeof(st));
	memset(block, 0, sizeof(block));

	if (slen == 0) {
		/* N = "" and S = "": cSHAKE(X, L, "", "") = SHAKE(X, L) */
		mtl_cshake_absorb(st, block, &fill, rate, in, in_len);
		mtl_cshake_final(st, block, fill, rate, 0x1F);
		mtl_cshake_squeeze(st, out, out_len, rate);
		return MTL_OK;
	}
	if (slen > (size_t)(UINT64_MAX / 8)) {
		LOG_ERROR("Invalid customization string");
		return MTL_BAD_PARAM;
	}

	/* bytepad(encode_string(N) || encode_string(S), rate)
	 * = left_encode(rate) || 01 00 || left_encode(len(S)*8) || S || zeros */
	enclen = mtl_left_encode(enc, (uint64_t)rate);
	mtl_cshake_absorb(st, block, &fill, rate, enc, enclen);
	enc[0] = 0x01;
	enc[1] = 0x00;
	mtl_cshake_absorb(st, block, &fill, rate, enc, 2);
	enclen = mtl_left_encode(enc, (uint64_t)slen * 8);
	mtl_cshake_absorb(st, block, &fill, rate, enc, enclen);
	mtl_cshake_absorb(st, block, &fill, rate, (const uint8_t *)custom, slen);
	/* Zero-pad the prefix to a multiple of rate.  block[] is already
	 * zero beyond fill; if fill == 0 the prefix ended on a block
	 * boundary and bytepad adds nothing. */
	if (fill > 0) {
		mtl_keccak_block(st, block, rate);
		memset(block, 0, rate);
		fill = 0;
	}

	mtl_cshake_absorb(st, block, &fill, rate, in, in_len);
	mtl_cshake_final(st, block, fill, rate, 0x04);
	mtl_cshake_squeeze(st, out, out_len, rate);
	return MTL_OK;
}

/*****************************************************************
* cSHAKE128/256 hash function.
* Uses cSHAKE128 for a 16-byte output and cSHAKE256 for 24/32-byte
* output, with N = "" and the customization string S = custom.  With
* custom = "" it returns plain SHAKE.
*
* @param out:     output hash buffer
* @param in:      Input buffer
* @param in_len:  Size of the input buffer
* @param out_len: Desired output size. Also interpreted as security parameter
* @param custom:  customization string S (NULL-terminated)
* @return MTL_OK on success
*/
MTLSTATUS mtl_hash_cshake(uint8_t * out, const uint8_t * in, size_t in_len, size_t out_len, const char *custom)
{
	if ((out == NULL) || (in == NULL) || (in_len == 0) || (out_len == 0) || (custom == NULL)) {
		return MTL_NULL_PTR;
	}
	if ((out_len != 16) && (out_len != 24) && (out_len != 32)) {
		LOG_ERROR("Invalid security parameter");
		return MTL_BAD_PARAM;
	}
	return mtl_cshake(out, out_len, in, in_len, custom);
}

/*****************************************************************
* Plain SHAKE128/256 hash function, retained for the original API and
* test vectors.  MTL_HASH_SHAKE in the node hashing functions uses
* mtl_hash_cshake() with the draft customization strings.
*
* @param out:     output hash buffer
* @param in:      Input buffer
* @param in_len:  Size of the input buffer
* @param out_len: Desired output size. Also interpreted as security parameter
* @return MTL_OK on success
*/
MTLSTATUS mtl_hash_shake(uint8_t * out, const uint8_t * in, size_t in_len, size_t out_len)
{
	const EVP_MD *hash_func = NULL;
	EVP_MD_CTX *mdctx = NULL;

	if ((out == NULL) || (in == NULL) || (in_len == 0) || (out_len == 0)) {
		return MTL_NULL_PTR;
	}
	// Create the SHAKE instantiation
	switch(out_len) {
		case 16:
			hash_func = EVP_shake128();
			break;
		case 24:
		case 32:
			hash_func = EVP_shake256();
			break;
		default:
			LOG_ERROR("Invalid security parameter");
			return MTL_BAD_PARAM;
	}
	mdctx = EVP_MD_CTX_new();
	if (mdctx == NULL) {
		return MTL_ERROR;
	}

	// Initalize the digest
	if (1 != EVP_DigestInit_ex(mdctx, hash_func, NULL)) {
		EVP_MD_CTX_free(mdctx);
		LOG_ERROR("Unable to allocate hash function");
		return MTL_ERROR;
	}
	// Add the data buffer
	if (1 != EVP_DigestUpdate(mdctx, in, in_len)) {
		EVP_MD_CTX_free(mdctx);
		LOG_ERROR("Unable to add message to digest");
		return MTL_ERROR;
	}
	// Finalize the digest
	if (1 != EVP_DigestFinalXOF(mdctx, out, out_len)) {
		EVP_MD_CTX_free(mdctx);
		LOG_ERROR("Unable to compute digest");
		return MTL_ERROR;
	}

	EVP_MD_CTX_free(mdctx);
	return MTL_OK;
}

/*****************************************************************
* Hash the message set with the rand
******************************************************************
 * @param sid:        Series identifier for this MTL node set
 * @param node_index:    Node identifier for this message
 * @param rand:       Randomizer for this message
 * @param rand_len:   Length of the rand byte array
 * @param msg_buffer: Byte array of the message that will be added
 * @param msg_len:    Length of the msg_buffer array
 * @param hash_out:       Pointer to byte array where hash is stored
 * @param hash_len:   Length of hash byte array. Also interpreted as security parameter
 * @param ctx:        Context string for this message; MUST be null as per draft-kaizer-dnsop-ml-dsa-mtl-dnssec-00
 * @param algorithm:  Type of algorithm used (#defined values) 
 * @return MTL_OK if successful
 */
MTLSTATUS mtl_node_set_hash_leaf(
				      SERIESID * sid,
				      MTL_INDEX node_index,
				      uint8_t * msg_buffer, uint32_t msg_len,
					  uint8_t * ctx, uint32_t ctx_len,
				      uint8_t * rand, uint32_t rand_len,
				      uint8_t * hash_out, uint32_t hash_len, 
					  uint8_t algorithm)
{
	uint8_t *buffer = NULL;
	uint32_t buffer_len = 0;
	uint32_t buffer_offset = 0;
	MTLSTATUS result;
	if ((sid == NULL) || (sid->length) == 0 || (rand == NULL) || (rand_len == 0)
	    || (msg_buffer == NULL) || (msg_len == 0) || (hash_out == NULL)
	    || (hash_len == 0)) {
		LOG_ERROR("Null parameters");
		return MTL_NULL_PTR;
	}
	if((hash_len != 16) && (hash_len != 24) && (hash_len != 32))
	{
		LOG_ERROR("Unsupported security parameter");
		return MTL_BAD_PARAM;
	}
	if ( (rand_len != hash_len) || (sid->length != 2*hash_len) ) {
		LOG_ERROR("Component security parameters mismatch");
		return MTL_BAD_PARAM;
	}

	// H_leaf from draft-kaizer-dnsop-ml-dsa-mtl-dnssec-00 section 5.2
	// Buffer is SID || Rand || leaf index || octet(OLEN(ctx)) || ctx || M
	buffer_len = sid->length + rand_len + sizeof(node_index) + 1 + ctx_len + msg_len;

	buffer = malloc(buffer_len);
	if(buffer == NULL) {
		LOG_ERROR("failed allocating data buffer");
		return MTL_RESOURCE_FAIL;
	}
	BUFFER_APPEND(buffer, buffer_offset, sid->id, sid->length);
	BUFFER_APPEND(buffer, buffer_offset, rand, rand_len);
	mtl_index_to_bytes(buffer+buffer_offset, node_index);
	buffer_offset += sizeof(MTL_INDEX);
	BUFFER_APPEND(buffer, buffer_offset, &ctx_len, 1);
	BUFFER_APPEND(buffer, buffer_offset, ctx, ctx_len);
	BUFFER_APPEND(buffer, buffer_offset, msg_buffer, msg_len);


	switch (algorithm) {
	case MTL_HASH_SHA2:
		result = mtl_hash_sha2(hash_out, buffer, buffer_len, hash_len);
		break;
	case MTL_HASH_SHAKE:
		result = mtl_hash_cshake(hash_out, buffer, buffer_len, hash_len, "MTLLEAF");
		break;
	default:
		LOG_ERROR("Invalid hashing algorithm");
		result = MTL_BAD_PARAM;
		break;
	}

	free(buffer);
	return result;
}

/*****************************************************************
* SHA2 Hashing a message and randomizer to produce a leaf node.
******************************************************************
 * @param sid:        Series identifier for this MTL node set
 * @param node_index:    Node identifier for this message
 * @param rand:       Randomizer for this message
 * @param rand_len:   Length of the rand byte array
 * @param msg_buffer: Byte array of the message that will be added
 * @param msg_len:    Length of the msg_buffer array
 * @param hash_out:       Pointer to byte array where hash is stored
 * @param hash_len:   Length of hash byte array. Also interpreted as security parameter
 * @param ctx:        Context string for this message; MUST be null as per draft-kaizer-dnsop-ml-dsa-mtl-dnssec
 * @param algorithm:  Type of algorithm used (#defined values) 
 * @return MTL_OK if successful
 */
MTLSTATUS mtl_node_set_hash_leaf_sha2(
					  SERIESID * sid,
				      MTL_INDEX node_index,
				      uint8_t * msg_buffer, uint32_t msg_len,
					  uint8_t * ctx, uint32_t ctx_len,
				      uint8_t * rand, uint32_t rand_len,
				      uint8_t * hash_out, uint32_t hash_len)
{
	return mtl_node_set_hash_leaf(sid, node_index, 
					  msg_buffer, msg_len, ctx, ctx_len,
					  rand, rand_len, hash_out, hash_len,
					  MTL_HASH_SHA2);
}

/*****************************************************************
* SHAKE Hashing a message and randomizer to produce a leaf node.
******************************************************************
 * @param sid:        Series identifier for this MTL node set
 * @param node_index:    Node identifier for this message
 * @param rand:       Randomizer for this message
 * @param rand_len:   Length of the rand byte array
 * @param msg_buffer: Byte array of the message that will be added
 * @param msg_len:    Length of the msg_buffer array
 * @param hash_out:       Pointer to byte array where hash is stored
 * @param hash_len:   Length of hash byte array. Also interpreted as security parameter
 * @param ctx:        Context string for this message; MUST be null as per draft-kaizer-dnsop-ml-dsa-mtl-dnssec
 * @param algorithm:  Type of algorithm used (#defined values) 
 * @return MTL_OK if successful
 */
MTLSTATUS mtl_node_set_hash_leaf_shake(
					  SERIESID * sid,
				      MTL_INDEX node_index,
				      uint8_t * msg_buffer, uint32_t msg_len,
					  uint8_t * ctx, uint32_t ctx_len,
				      uint8_t * rand, uint32_t rand_len,
				      uint8_t * hash_out, uint32_t hash_len)
{
	return mtl_node_set_hash_leaf(sid, node_index, 
					  msg_buffer, msg_len, ctx, ctx_len,
					  rand, rand_len, hash_out, hash_len,
					  MTL_HASH_SHAKE);
}

/*****************************************************************
* Hashing Two Child Nodes to Produce an Internal Node.
******************************************************************
 * @param sid:        Series ID generated for the MTL node set
 * @param index_left:   Left index of this node's address
 * @param index_right:  Right index of this node's address
 * @param hash_left:   Pointer to byte array for left child hash
 * @param hash_right:  Pointer to byte array for right child hash
 * @param hash_out:       Pointer where the resulting hash is placed
 * @param hash_len:   Length of hash byte arrays
 * @param algorithm:  Type of algorithm used (#defined values) 
 * @return MTL_OK if successful 
 */
MTLSTATUS mtl_node_set_hash_int(
				  SERIESID * sid,
				  MTL_INDEX index_left,
				  MTL_INDEX index_right,
				  uint8_t * hash_left,
				  uint8_t * hash_right, uint8_t * hash_out,
				  uint32_t hash_len, uint8_t algorithm)
{
	uint8_t *buffer;
	uint32_t buffer_offset = 0;
	MTLSTATUS result;
	uint32_t buffer_len = 0;

	if (sid == NULL || hash_left == NULL || hash_right == NULL || hash_out == NULL) {
		LOG_ERROR("Null parameters");
		return MTL_NULL_PTR;
	}
	if (sid->length != 2*hash_len) {
		LOG_ERROR("Invalid parameters");
		return MTL_BAD_PARAM;
	}

	// H_int from draft-kaizer-dnsop-ml-dsa-mtl-dnssec-00 section 5.2
	// H(SID || index_left || index_right || hash_left || hash_right)
	buffer_len = sid->length + 2*sizeof(index_left) + 2*hash_len;
	buffer = malloc(buffer_len);
	if (buffer == NULL) {
		LOG_ERROR("Unable to allocate buffer");
		return MTL_RESOURCE_FAIL;
	}
	BUFFER_APPEND(buffer, buffer_offset, sid->id, sid->length);
	mtl_index_to_bytes(buffer+buffer_offset, index_left);
	buffer_offset += sizeof(MTL_INDEX);
	mtl_index_to_bytes(buffer+buffer_offset, index_right);
	buffer_offset += sizeof(MTL_INDEX); 
	BUFFER_APPEND(buffer, buffer_offset, hash_left, hash_len);
	BUFFER_APPEND(buffer, buffer_offset, hash_right, hash_len);


	switch (algorithm) {
	case MTL_HASH_SHA2:
		result = mtl_hash_sha2(hash_out, buffer, buffer_len, hash_len);
		break;
	case MTL_HASH_SHAKE:
		result = mtl_hash_cshake(hash_out, buffer, buffer_len, hash_len, "MTLINT");
		break;
	default:
		LOG_ERROR("Invalid hashing algorithm");
		result = MTL_BAD_PARAM;
		break;
	}

	free(buffer);
	return result;
}

/*****************************************************************
* SHA2 Hashing Child Nodes to Produce an Internal Node.
******************************************************************
 * @param sid:        Series ID generated for the MTL node set
 * @param index_left:   Node Id for the left child node
 * @param index_right:  Node Id for the right child node
 * @param hash_left:   Pointer to byte array for left child hash
 * @param hash_right:  Pointer to byte array for right child hash
 * @param hash:       Pointer where the resulting hash is placed
 * @param hash_len:   Length of hash byte array
 * @return MTL_OK if successful 
 */
MTLSTATUS mtl_node_set_hash_int_sha2(
				       SERIESID * sid,
				       MTL_INDEX index_left,
				       MTL_INDEX index_right,
				       uint8_t * hash_left,
				       uint8_t * hash_right, uint8_t * hash,
				       uint32_t hash_len)
{
	return mtl_node_set_hash_int(sid, index_left, index_right,
					 hash_left, hash_right, hash, hash_len,
					 MTL_HASH_SHA2);
}

/*****************************************************************
* SHAKE Hashing Child Nodes to Produce an Internal Node.
******************************************************************
 * @param sid:        Series ID generated for the MTL node set
 * @param index_left:   Node Id for the left child node
 * @param index_right:  Node Id for the right child node
 * @param hash_left:   Pointer to byte array for left child hash
 * @param hash_right:  Pointer to byte array for right child hash
 * @param hash:       Pointer where the resulting hash is placed
 * @param hash_len:   Length of hash byte array
 * @return MTL_OK if successful 
 */
MTLSTATUS mtl_node_set_hash_int_shake(
					SERIESID * sid,
					MTL_INDEX index_left,
					MTL_INDEX index_right,
					uint8_t * hash_left,
					uint8_t * hash_right, uint8_t * hash,
					uint32_t hash_len)
{
	return mtl_node_set_hash_int(sid, index_left, index_right,
					 hash_left, hash_right, hash, hash_len,
					 MTL_HASH_SHAKE);
}
