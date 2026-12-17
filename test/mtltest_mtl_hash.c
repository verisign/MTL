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
#include <stdio.h>
#include "mtl_hash.h"
#include <assert.h>
#include <string.h>

#include "mtltest.h"
#include "mtltest_test_vectors.h"

// Prototypes for testing functions
uint8_t mtltest_hash_shake(void);
uint8_t mtltest_node_set_hash_leaf(void);
uint8_t mtltest_node_set_hash_leaf_shake(void);
uint8_t mtltest_node_set_hash_int(void);
uint8_t mtltest_node_set_hash_int_shake(void);

uint8_t mtltest_mtl_hash(void)
{
	NEW_TEST("MTL Hash Internal Function Tests");

	RUN_TEST(mtltest_hash_shake,
		 "Verify the SHAKE implementation for tree hashing");
	RUN_TEST(mtltest_node_set_hash_leaf,
		 "Verify the leaf hashing wrapper");
	RUN_TEST(mtltest_node_set_hash_int,
		 "Verify the internal node hashing wrapper");
	
	return 0;
}

/**
 * Verify the mtl_hash_cshake hashing function
 */
uint8_t mtltest_hash_shake(void)
{
	const uint8_t data[] = "Test Message";
	const char ctx[] = "Test Custom";
	uint8_t data_len = 12;
	uint8_t hash[EVP_MAX_MD_SIZE];
	uint32_t hash_len = 0;
	// Temporarily using SHAKE outputs; update when cSHAKE support implemented
	uint8_t output_shake128[] = MTL_TEST_VECTOR_HASH_SHAKE128_BASE;
	uint8_t output_shake256[] = MTL_TEST_VECTOR_HASH_SHAKE256_BASE;

	// Test a hash of length 32 bytes (256 bits)
	memset(hash, 0, EVP_MAX_MD_SIZE);
	hash_len = 32;
	assert(mtl_hash_cshake(hash, data, data_len, hash_len, ctx) == MTL_OK);
	assert(memcmp(hash, output_shake256, hash_len) == 0);

	// Test a hash of length 16 bytes (128 bits)
	memset(hash, 0, EVP_MAX_MD_SIZE);
	hash_len = 16;
	assert(mtl_hash_cshake(hash, data, data_len, hash_len, ctx) == MTL_OK);
	assert(memcmp(hash, output_shake128, hash_len) == 0);

	// Test a hash of length 24 bytes (192 bits)
	memset(hash, 0, EVP_MAX_MD_SIZE);
	hash_len = 24;
	assert(mtl_hash_cshake(hash, data, data_len, hash_len, ctx) == MTL_OK);
	assert(memcmp(hash, output_shake256, hash_len) == 0);

	// Re-test a hash of length 32 bytes (256 bits) to ensure no residuals
	memset(hash, 0, EVP_MAX_MD_SIZE);
	hash_len = 32;
	assert(mtl_hash_cshake(hash, data, data_len, hash_len, ctx) == MTL_OK);
	assert(memcmp(hash, output_shake256, hash_len) == 0);

	// Test data and ctx mismatches
	const uint8_t data2[] = "Test Messagf";
	const char ctx2[] = "Test Custon";
	hash_len = 16;
	
	memset(hash, 0, EVP_MAX_MD_SIZE);
	assert(mtl_hash_cshake(hash, data2, data_len, hash_len, ctx) == MTL_OK);
	assert(memcmp(hash, output_shake128, hash_len) != 0);

	memset(hash, 0, EVP_MAX_MD_SIZE);
	assert(mtl_hash_cshake(hash, data, data_len, hash_len, ctx2) == MTL_OK);
	assert(memcmp(hash, output_shake128, hash_len) != 0);


	return 0;
}

/**
 * Verify a single instance of node set leaf hashing function
 */
uint8_t mtltest_node_set_hash_leaf_single(
	SERIESID sid, uint32_t node_index,
	uint8_t * msg_buffer, uint32_t msg_len,
	uint8_t * ctx, uint32_t ctx_len,
	uint8_t * randomizer,
	H_LEAF * h_leaf,
	uint8_t * target_hash, size_t hash_len)
{
	uint8_t hash[EVP_MAX_MD_SIZE];
	memset(hash, 0, EVP_MAX_MD_SIZE);

	sid.length=2*hash_len;
	assert((*h_leaf)(&sid, node_index, 
		msg_buffer, msg_len, ctx, ctx_len,
		randomizer, hash_len, hash, hash_len) == MTL_OK);

	fprintf(stderr, "hash=%zu\n", hash_len);
	for (size_t i =0; i < hash_len; i++) fprintf(stderr, "%02x", hash[i]);
	fprintf(stderr, "\n");
	for (size_t i =0; i < hash_len; i++) fprintf(stderr, "%02x", target_hash[i]);
	fprintf(stderr, "\n");
	fflush(stderr);	

	assert(memcmp(hash, target_hash, hash_len) == 0);

	return 0;
}

/**
 * Verify the node set leaf hashing wrapper
 */
uint8_t mtltest_node_set_hash_leaf(void)
{
	SERIESID sid;
	uint8_t sid_id[] = MTL_TEST_VECTOR_SID;
	memcpy(sid.id, sid_id, 64);
	uint32_t node_index = 0xfedcba98;

	uint8_t randomizer[] = MTL_TEST_VECTOR_HASH_RANDOMIZER;
	uint8_t msg_buffer[] = "Test Message";
	uint32_t msg_len = 12;
	uint8_t ctx[] = "Context String";
	uint32_t ctx_len = 14;

	uint8_t shake_16_output[] = MTL_TEST_VECTOR_HASH_SHAKE_16_LEAF;
	uint8_t shake_24_output[] = MTL_TEST_VECTOR_HASH_SHAKE_24_LEAF;
	uint8_t shake_32_output[] = MTL_TEST_VECTOR_HASH_SHAKE_32_LEAF;

	// cSHAKE tests
	mtltest_node_set_hash_leaf_single(sid, node_index, 
										msg_buffer, msg_len, 
										ctx, ctx_len, randomizer, 
										mtl_node_set_hash_leaf_cshake, shake_16_output, 16);
	mtltest_node_set_hash_leaf_single(sid, node_index, 
										msg_buffer, msg_len, 
										ctx, ctx_len, randomizer, 
										mtl_node_set_hash_leaf_cshake, shake_24_output, 24);
	mtltest_node_set_hash_leaf_single(sid, node_index, 
										msg_buffer, msg_len, 
										ctx, ctx_len, randomizer, 
										mtl_node_set_hash_leaf_cshake, shake_32_output, 32);
	
	return 0;
}

/**
 * Verify a single instance of node set internal hashing function
 */
uint8_t mtltest_node_set_hash_int_single(
	SERIESID sid, MTL_INDEX adrs_left, MTL_INDEX adrs_right,
	uint8_t * child_left, uint8_t * child_right,
	H_INT * h_int,
	uint8_t * target_hash, size_t hash_len)
{
	uint8_t hash[EVP_MAX_MD_SIZE];
	memset(hash, 0, EVP_MAX_MD_SIZE);

	sid.length=2*hash_len;
	assert((*h_int)(&sid, adrs_left, adrs_right, 
		child_left, child_right, 
		hash, hash_len) == MTL_OK);
	assert(memcmp(hash, target_hash, hash_len) == 0);

	return 0;
}

/**
 * Verify the node set internal hashing function
 */
uint8_t mtltest_node_set_hash_int(void)
{

	SERIESID sid;
	uint8_t sid_id[] = MTL_TEST_VECTOR_SID;
	memcpy(sid.id, sid_id, 64);
	MTL_INDEX adrs_left =  0xabcd4000;
	MTL_INDEX adrs_right = 0xabcd8000;
	uint8_t child_left[] = MTL_TEST_VECTOR_HASH_CHILD_LEFT;
	uint8_t child_right[] = MTL_TEST_VECTOR_HASH_CHILD_RIGHT;

	uint8_t shake_16_output[] = MTL_TEST_VECTOR_HASH_SHAKE_16_INT;
	uint8_t shake_24_output[] = MTL_TEST_VECTOR_HASH_SHAKE_24_INT;
	uint8_t shake_32_output[] = MTL_TEST_VECTOR_HASH_SHAKE_32_INT;
	
	// SHAKE tests
	mtltest_node_set_hash_int_single(sid, adrs_left, adrs_right,
										child_left, child_right,
										mtl_node_set_hash_int_cshake,
										shake_16_output, 16);
	mtltest_node_set_hash_int_single(sid, adrs_left, adrs_right,
										child_left, child_right,
										mtl_node_set_hash_int_cshake,
										shake_24_output, 24);
	mtltest_node_set_hash_int_single(sid, adrs_left, adrs_right,
										child_left, child_right,
										mtl_node_set_hash_int_cshake,
										shake_32_output, 32);


	return 0;
}