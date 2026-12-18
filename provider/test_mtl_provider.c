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
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/err.h>
#include <mtllib/mtllib.h>
#include "mtl_params.h"

#define provider_assert(condition, description) do { \
    if (condition) { } \
    else { fprintf(stderr, " Test Failed: %s!\n", description); ERR_print_errors_fp(stderr); fflush(stderr); assert(condition);} \
    ERR_clear_error(); } while (0)


/**
 * MTL OpenSSL Provider Test - Import public key from provider by string
 * @param alg Pointer algorithm string
 * @param pub Public key buffer
 * @param sid Pointer to the returned series ID 
 * @return Public Key or Null for None
 */
static EVP_PKEY *mtl_prov_test_import_pub(const char *alg, MTLLIB_BUFFER *pub, SERIESID* sid)
{
    EVP_PKEY *pub_key = NULL;
    OSSL_PARAM ossl_param[3];
    int n = 0;

    EVP_PKEY_CTX *key_ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, "provider=mtl");
    ossl_param[n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, mtllib_buffer_data_ptr(pub), mtllib_buffer_in_use(pub));
    if (sid)
    {
        ossl_param[n++] = OSSL_PARAM_construct_octet_string(MTL_PARAM_SID, sid->id, sid->length);
    }
    ossl_param[n] = OSSL_PARAM_construct_end();
    if (key_ctx == NULL)
    {
        pub_key = NULL;
    }
    else if (EVP_PKEY_fromdata_init(key_ctx) < 0)
    {
        pub_key = NULL;
    }
    else if (EVP_PKEY_fromdata(key_ctx, &pub_key, EVP_PKEY_PUBLIC_KEY, ossl_param) <= 0)
    {
        pub_key = NULL;
    }
    EVP_PKEY_CTX_free(key_ctx);
    return pub_key;
}

/**
 * MTL OpenSSL Provider Test - Verify a message given a key, signature, message, and ladder
 * @param pub_key_ptr Pointer algorithm public key
 * @param sig Pointer signature buffer
 * @param msg Pointer message buffer
 * @param ladder Optional pointer to a ladder buffer
 * @param kind Pointer to the signature kind "condensed" or "full"
 * @param src Pointer to the ladder used to verify
 * @param leaf Pointer to the leaf index
 * @param final_ladder Pointer to the ladder that was used to verify the auth path
 * @param final_sid Pointer to the sid that was used to verify the auth path
 * @return 1 if successful and 0 or negative number if failed
 */
static int mtl_prov_test_do_verify(EVP_PKEY *pub_key_ptr, MTLLIB_BUFFER *sig, MTLLIB_BUFFER *msg, MTLLIB_BUFFER *ladder,
                     char *kind, char *src, uint64_t *leaf, uint8_t *final_ladder, uint64_t *final_ladder_size, uint8_t *final_sid, int* sec_cat)
{
    EVP_PKEY_CTX *pkey_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pub_key_ptr, "provider=mtl");
    OSSL_PARAM in_param[2];
    OSSL_PARAM ctx_param[6];
    OSSL_PARAM sig_param[3];    
    int n = 0;
    int status = 0;

    if (ladder)
    {
        in_param[n++] = OSSL_PARAM_construct_octet_string(MTL_PARAM_LADDER, mtllib_buffer_data_ptr(ladder), mtllib_buffer_in_use(ladder));
    }
    in_param[n] = OSSL_PARAM_construct_end();
    if (pkey_ctx == NULL || EVP_PKEY_verify_init_ex(pkey_ctx, in_param) <= 0)
    {
        EVP_PKEY_CTX_free(pkey_ctx);
        return -1;
    }
    status = EVP_PKEY_verify(pkey_ctx, mtllib_buffer_data_ptr(sig), mtllib_buffer_in_use(sig), mtllib_buffer_data_ptr(msg), mtllib_buffer_in_use(msg));
    if (kind)
    {
        kind[0] = 0;
        src[0] = 0;
        *leaf = 999999;
        final_ladder[0] = 0;  
        *final_ladder_size = 0;   
        ctx_param[0] = OSSL_PARAM_construct_utf8_string(MTL_PARAM_SIG_KIND, kind, 16);
        ctx_param[1] = OSSL_PARAM_construct_utf8_string(MTL_PARAM_LADDER_SOURCE, src, 16);
        ctx_param[2] = OSSL_PARAM_construct_uint64(MTL_PARAM_LEAF_INDEX, leaf);
        ctx_param[3] = OSSL_PARAM_construct_octet_string(MTL_PARAM_LADDER, final_ladder, 65535);
        ctx_param[4] = OSSL_PARAM_construct_uint64(MTL_PARAM_LADDER_LENGTH, final_ladder_size);   
        ctx_param[5] = OSSL_PARAM_construct_end();
        EVP_PKEY_CTX_get_params(pkey_ctx, ctx_param);

        final_sid[0] = 0;
        *sec_cat = 9999999;  
        sig_param[0] = OSSL_PARAM_construct_octet_string(MTL_PARAM_SID, final_sid, MTL_SID_MAX);
        sig_param[1] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_SECURITY_CATEGORY, sec_cat);     
        sig_param[2] = OSSL_PARAM_construct_end();
        EVP_PKEY_get_params(pub_key_ptr, sig_param);
    }
    EVP_PKEY_CTX_free(pkey_ctx);
    return status;
}

/**
 * MTL OpenSSL Provider Test - Test a specific algorithm
 * @param alg Pointer to algorithm string to test
 * @return 0 if successful or dump to log if assert fails
 */
static int run_alg(const char *alg)
{
    #define NUM_MSGS 5
    const char *msgs[NUM_MSGS] = {"msg zero", "msg one", "msg two", "msg three", "msg four"};
    MTLLIB_CTX *sk = NULL;
    MTL_HANDLE *h[NUM_MSGS];
    MTLLIB_BUFFER *full_sig[NUM_MSGS];
    MTLLIB_BUFFER *cond_sig[NUM_MSGS];
    SERIESID sid;
    MTLLIB_BUFFER *b = NULL;
    MTLLIB_BUFFER *pub_key = NULL;
    MTLLIB_BUFFER *key_copy = NULL;
    MTLLIB_BUFFER *ladder = NULL;
    char kind[16], src[16];
    uint64_t leaf = 0;
    int i = 0;
    uint8_t final_ladder[65535];
    size_t final_ladder_size = 0;
    size_t ladder_only_size = 0;
    uint8_t final_sid[MTL_SID_MAX];
    int sec_cat = 0;
    int hash_size = 16;

    MTLLIB_BUFFER* message = NULL;
    MTLLIB_BUFFER *msg0_sig = NULL;
    MTLLIB_BUFFER *msg1_sig = NULL; 
    MTLLIB_BUFFER *test_sig = NULL; 
    MTLLIB_BUFFER *bad_ladder = NULL; 
    MTLLIB_BUFFER *shortpub = NULL;

    fprintf(stderr, " Testing MTL provider with algorithm %s\n", alg);

    if (mtllib_key_new((char *)alg, &sk) != MTLLIB_OK)
    {
        fprintf(stderr, "mtllib_key_new_failed");
        return 2;
    }
    mtllib_buffer_initialize(&pub_key, mtllib_pubkey_to_buffer_length(sk), NULL);
    mtllib_pubkey_to_buffer(sk, pub_key);
    mtllib_buffer_clone(&key_copy, pub_key);

    // Append the messages to the node set
    for (i = 0; i < NUM_MSGS; i++)
    {
        MTLLIB_BUFFER *m;
        mtllib_buffer_initialize(&m, strlen(msgs[i]), (uint8_t *)msgs[i]);
        if (mtllib_sign_append(sk, m, &h[i]) != MTLLIB_OK)
        {
            mtllib_key_free(sk);
            return 2;
        }
        mtllib_buffer_free(m);
    }
    mtllib_buffer_initialize(&b, mtllib_sign_get_signed_ladder_length(sk), NULL);
    mtllib_sign_get_signed_ladder(sk, b);
    mtllib_buffer_clone(&ladder, b);
    mtllib_buffer_free(b);

    // Create the signature buffers
    for (i = 0; i < NUM_MSGS; i++)
    {
        mtllib_buffer_initialize(&b, mtllib_sign_get_full_sig_length(sk, h[i]), NULL);
        mtllib_sign_get_full_sig(sk, h[i], b);
        mtllib_buffer_clone(&full_sig[i], b);
        mtllib_buffer_free(b);
        mtllib_buffer_initialize(&b, mtllib_sign_get_condensed_sig_length(sk, h[i]), NULL);
        mtllib_sign_get_condensed_sig(sk, h[i], b);
        mtllib_buffer_clone(&cond_sig[i], b);
        mtllib_buffer_free(b);
    }
 
    sid.length = h[0]->sid_len;
    memcpy(&sid.id, h[0]->sid, sid.length);
    // Free the test signature keys and handles
    mtllib_key_free(sk);
    for (i = 0; i < NUM_MSGS; i++) {
        mtllib_sign_free_handle(&h[i]);
    }

    // Import public key
    EVP_PKEY *pk = mtl_prov_test_import_pub(alg, key_copy, NULL);
    provider_assert(pk != NULL, "Import public key");

    for (i = 0; i < NUM_MSGS; i++)
    {
        // full signature with no ladder
        mtllib_buffer_initialize(&message, strlen(msgs[i]), (uint8_t *)msgs[i]);
        provider_assert(mtl_prov_test_do_verify(pk, full_sig[i], message, NULL, kind, src, &leaf, &final_ladder[0], &final_ladder_size, &final_sid[0], &sec_cat) == 1, "full signature with no ladder");
        provider_assert(!strcmp(kind, "full"), "full signature with no ladder");
        provider_assert(!strcmp(src, "embedded"), "full signature with no ladder");
        provider_assert(leaf == (uint64_t)i, "full signature with no ladder");
        provider_assert(memcmp(&final_sid[0], &sid.id, sid.length) == 0, "full signature with no ladder");
        provider_assert(final_ladder_size > 0, "full signature with no ladder");   
        provider_assert(mtllib_buffer_in_use(ladder) > 0, "full signature with no ladder");    
        provider_assert(final_ladder_size <= mtllib_buffer_in_use(ladder), "full signature with no ladder"); 
        // Ladder in full signature may have different bytes due to randomness when signing.
        ladder_only_size = mtllib_sig_buffer_get_ladder_length(ladder, hash_size);
        provider_assert(memcmp(&final_ladder[0], mtllib_buffer_data_ptr(ladder), ladder_only_size) == 0, "full signature with no ladder");     
        provider_assert(sec_cat == 1, "full signature with no ladder");   

        // condensed sig + signed ladder
        provider_assert(mtl_prov_test_do_verify(pk, cond_sig[i], message, ladder, kind, src, &leaf, &final_ladder[0], &final_ladder_size, &final_sid[0], &sec_cat) == 1, "condensed sig + signed ladder");
        provider_assert(!strcmp(kind, "condensed"), "condensed sig + signed ladder");
        provider_assert(!strcmp(src, "supplied"), "condensed sig + signed ladder");
        provider_assert(leaf == (uint64_t)i, "condensed sig + signed ladder");
        provider_assert(memcmp(&final_sid[0], &sid.id, sid.length) == 0, "condensed sig + signed ladder");
        provider_assert(final_ladder_size > 0, "condensed sig + signed ladder");
        provider_assert(mtllib_buffer_in_use(ladder) > 0, "condensed sig + signed ladder");
        provider_assert(final_ladder_size <= mtllib_buffer_in_use(ladder), "condensed sig + signed ladder");       
        provider_assert(memcmp(&final_ladder[0], mtllib_buffer_data_ptr(ladder), final_ladder_size) == 0, "condensed sig + signed ladder");      
        provider_assert(sec_cat == 1, "condensed sig + signed ladder");   
        mtllib_buffer_free(message);
    }

    mtllib_buffer_initialize(&msg0_sig, strlen(msgs[0]), (uint8_t *)msgs[0]);
    mtllib_buffer_initialize(&msg1_sig, strlen(msgs[1]), (uint8_t *)msgs[1]);
    provider_assert(mtl_prov_test_do_verify(pk, cond_sig[0], msg0_sig, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == 0, "Verify condensed signature w/o ladder behavior with wrong message");
    provider_assert(mtl_prov_test_do_verify(pk, full_sig[0], msg1_sig, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == 0, "Verify full signature with wrong message");
    provider_assert(mtl_prov_test_do_verify(pk, cond_sig[0], msg1_sig, ladder, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == 0, "Verify condensed signature w/ladder behavior with wrong message");
    provider_assert(mtl_prov_test_do_verify(pk, full_sig[1], msg0_sig, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == 0, "Verify full signature with wrong message");
    mtllib_buffer_free(msg1_sig);

    // full sig, flipped auth-path hash bit rejected
    mtllib_buffer_clone(&test_sig, full_sig[0]); 
    test_sig->buffer_data[mtllib_buffer_in_use(cond_sig[0])-1] ^= 1;
    provider_assert(mtl_prov_test_do_verify(pk, test_sig, msg0_sig, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == 0, "Verify full signature with bad auth path");
    mtllib_buffer_free(test_sig);

    // full sig, flipped randomizer bit rejected
    mtllib_buffer_clone(&test_sig, full_sig[0]);   
    test_sig->buffer_data[2 + 2 * mtllib_sig_buffer_get_hash_size((char *)alg) + 3] ^= 1;    
    provider_assert(mtl_prov_test_do_verify(pk, test_sig, msg0_sig, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == 0, "Verify full signature with bad randomizer");
    mtllib_buffer_free(test_sig);

    // full sig with corrupted ladder signature rejected
    mtllib_buffer_clone(&test_sig, full_sig[0]);       
    test_sig->buffer_data[mtllib_buffer_in_use(test_sig)-1] ^= 1;
    provider_assert(mtl_prov_test_do_verify(pk, test_sig, msg0_sig, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == 0, "Verify full signature with bad ladder");
    mtllib_buffer_free(test_sig);

    // forged ladder refused at set time
    mtllib_buffer_clone(&bad_ladder, ladder);
    bad_ladder->buffer_data[mtllib_buffer_in_use(bad_ladder)-1] ^= 1;
    provider_assert(mtl_prov_test_do_verify(pk, cond_sig[0], msg0_sig, bad_ladder, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == -1, "Verify condensed signature with bad ladder");
    mtllib_buffer_free(bad_ladder);

    // ladder with altered body refused at set time
    mtllib_buffer_clone(&bad_ladder, ladder);    
    bad_ladder->buffer_data[4] ^= 1;    
    provider_assert(mtl_prov_test_do_verify(pk, cond_sig[0], msg0_sig, bad_ladder, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == -1, "Verify ladder with bad data buffer");
    mtllib_buffer_free(bad_ladder);

    // Test that a short public key is refused when importing
    mtllib_buffer_initialize(&shortpub, mtllib_buffer_in_use(pub_key)-1, NULL);
    mtllib_buffer_append(shortpub, mtllib_buffer_data_ptr(pub_key), mtllib_buffer_in_use(pub_key)-1);
    provider_assert(mtl_prov_test_import_pub(alg, shortpub, NULL) == NULL, "Verify a short public key is refused when importing");
    mtllib_buffer_free(shortpub);
    mtllib_buffer_free(pub_key);

    // EVP_DigestVerify (message API) verifies condensed sig
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    OSSL_PARAM ip[2] = {OSSL_PARAM_construct_octet_string(MTL_PARAM_LADDER, mtllib_buffer_data_ptr(ladder), mtllib_buffer_in_use(ladder)),
                        OSSL_PARAM_construct_end()};
    provider_assert(EVP_DigestVerifyInit_ex(mc, NULL, NULL, NULL, "provider=mtl", pk, ip) > 0, "EVP_DigestVerify (message API) verifies condensed sig");
    provider_assert(EVP_DigestVerify(mc, mtllib_buffer_data_ptr(cond_sig[2]), mtllib_buffer_in_use(cond_sig[2]), (uint8_t *)msgs[2], strlen(msgs[2])) == 1, "EVP_DigestVerify (message API) verifies condensed sig");
    EVP_MD_CTX_free(mc);

    // Signing is not supported
    EVP_PKEY_CTX *key_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pk, "provider=mtl");
    provider_assert(key_ctx != NULL, "Signing is not supported");
    provider_assert(EVP_PKEY_sign_init(key_ctx) <= 0, "Signing is not supported");
    EVP_PKEY_CTX_free(key_ctx);

    // Key params; algorithm + public key round-trip
    char name[64] = "";
    uint8_t *tmp_data = malloc(mtllib_buffer_in_use(key_copy));
    size_t el = 0;
    EVP_PKEY_get_utf8_string_param(pk, MTL_PARAM_ALGORITHM, name, sizeof name, NULL);
    EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY, tmp_data, mtllib_buffer_in_use(key_copy), &el);
    provider_assert(!strcmp(name, alg), "Key params; algorithm + public key round-trip");
    provider_assert(el == mtllib_buffer_in_use(key_copy), "Key params; algorithm + public key round-trip");
    provider_assert(!memcmp(tmp_data, mtllib_buffer_data_ptr(key_copy), mtllib_buffer_in_use(key_copy)), "Key params; algorithm + public key round-trip");
    free(tmp_data);

    // Clean up after tests
    for (i = 0; i < NUM_MSGS; i++) {
        mtllib_buffer_free(full_sig[i]);
        mtllib_buffer_free(cond_sig[i]);
    }
    mtllib_buffer_free(msg0_sig);
    mtllib_buffer_free(ladder);
    mtllib_buffer_free(key_copy);
    EVP_PKEY_free(pk);
    return 0;
}

/* List of algorithms to test with the provider*/
static const char *all_algs[] = {
    "MTL-SLH-DSA-SHAKE-128s",
    "MTL-ML-DSA-44",
    "MTL-ML-DSA-65",
    "MTL-ML-DSA-87"
};



/**
 * MTL OpenSSL Provider Test - Test program main 
 * @param argc Count of arguments
 * @param argv Pointer to array of character arguments
 * @return 0 if successful, 77 for skipped test, and 99 for significiant error
 */
int main(int argc, char **argv)
{
    size_t i = 0;
    size_t ran = 0;
    OSSL_PROVIDER *default_prov;
    OSSL_PROVIDER *mtl_prov;
    OSSL_LIB_CTX *libctx = NULL;
    int fails = 0;
    int total = 0;

    const char *custom_modules_dir = ".libs/";
    if (OSSL_PROVIDER_set_default_search_path(libctx, custom_modules_dir) != 1)
    {
        fprintf(stderr, "Failed to set provider search path\n");
        ERR_print_errors_fp(stderr);
        // make check has special value for total failure (99)
        return 99;
    }

    default_prov = OSSL_PROVIDER_load(libctx, "default");
    mtl_prov = OSSL_PROVIDER_load(libctx, "mtl");
    if (default_prov == NULL || mtl_prov == NULL)
    {
        fprintf(stderr, "Cannot load the 'mtl' provider module (is OPENSSL_MODULES set?)\n");
        ERR_print_errors_fp(stderr);
        // make check has special value for total failure (99)
        return 99;
    }
    // Verify mtl provider module loads
    provider_assert(OSSL_PROVIDER_available(libctx, "mtl"), "Verify mtl provider module loads");

    if (argc > 1)
    {
        for (i = 1; i < (size_t)argc; i++)
        {
            if (run_alg(argv[i]) != 0)
                fails++, total++;
            ran++;
        }
    }
    else
    {
        for (i = 0; i < sizeof(all_algs) / sizeof(all_algs[0]); i++)
        {
            if (run_alg(all_algs[i]) != 0)
                fails++, total++;
            ran++;
        }
    }
    ERR_clear_error();
    OSSL_PROVIDER_unload(mtl_prov);
    OSSL_PROVIDER_unload(default_prov);
    printf("\n%d/%d checks passed across %zu parameter set(s)\n", total - fails, total, ran);
    if (ran == 0)
    {
        // make check has special value of 77 for skipped test
        return 77;
    }
    return fails != 0;
}