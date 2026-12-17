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
#include <string.h>

#include "mtl.h"
#include "mtl_util.h"

#include "mtllib.h"
#include "mtllib_util.h"
#include "mtllib_schemes.h"
#include "mtl_error.h"

#include <openssl/rand.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

/**
 * MTL Library Get Algorithm Properties Utility
 * @param keystr Key string
 * @return MTL_ALGORITHM_PROPS Algorithm properties struct
 *                             (or NULL if not present)
 */
MTL_ALGORITHM_PROPS *mtllib_util_get_algorithm_props(char *keystr)
{
    size_t algo_idx = 0;

    // Find the appropriate algorithm
    while (sig_algos[algo_idx].name != NULL)
    {
        if (strcmp(sig_algos[algo_idx].name, (char *)keystr) == 0)
        {
            return &sig_algos[algo_idx];
        }
        algo_idx++;
    }
    return NULL;
}

/**
 * MTL Library Write Key Algorithms
 * @param fp pointer to the file stream to write the algorithm identifiers
 * @return MTLLIB_STATUS MTLLIB_OK on success
 */
MTLLIB_STATUS mtllib_key_write_algorithms(FILE *fp)
{
    uint16_t algo_idx = 0;

    if (fp == NULL)
    {
        return MTLLIB_NULL_PARAMS;
    }

    while (sig_algos[algo_idx].name != NULL)
    {
        fprintf(fp, "      %s\n", sig_algos[algo_idx].name);
        algo_idx++;
    }
    return MTLLIB_OK;
}

static MTLLIB_STATUS mtllib_util_setup_sig_scheme_openssl(MTLLIB_CTX *mtllib_ctx,
                                                         uint8_t *sk,
                                                         size_t sk_len,
                                                         uint8_t *pk,
                                                         size_t pk_len)
{
    // Create the new underlying singnature and allocate space for keys
    MTL_ALGORITHM_PROPS *alg = NULL;
    EVP_SIGNATURE *probe = NULL;

    if (mtllib_ctx == NULL || mtllib_ctx->algo_params == NULL || mtllib_ctx->algo_params->scheme_str == NULL)
    {
        return MTLLIB_NULL_PARAMS;
    }

    alg = mtllib_ctx->algo_params;
    if ((alg->pk_len == 0) || (alg->sk_len == 0) || (alg->sig_len == 0) || 
        ((probe = EVP_SIGNATURE_fetch(NULL, alg->scheme_str, NULL)) == NULL)) {
        LOG_ERROR("Algorithm not available in OpenSSL")
        return MTLLIB_UNSUPPORTED_FEATURE;
    }
    EVP_SIGNATURE_free(probe);

    // Record the alg and sizes; allocate space for keys
    mtllib_ctx->signature = calloc(1, sizeof(MTL_SIG_SCHEME));
    if (mtllib_ctx->signature == NULL)
    {
        LOG_ERROR("Unable to initalize keys");
        return MTLLIB_MEMORY_ERROR;
    }

    // allocate from values set in schemes
    mtllib_ctx->signature->method_name = alg->scheme_str;
    mtllib_ctx->signature->length_public_key = alg->pk_len;
    mtllib_ctx->signature->length_secret_key = alg->sk_len;
    mtllib_ctx->signature->length_signature = alg->sig_len;

    mtllib_ctx->secret_key = calloc(1, mtllib_ctx->signature->length_secret_key);
    mtllib_ctx->public_key = calloc(1, mtllib_ctx->signature->length_public_key);

    if ((mtllib_ctx->public_key == NULL) || (mtllib_ctx->secret_key == NULL))
    {
        LOG_ERROR("Unable allocate key memory");
        return MTLLIB_MEMORY_ERROR;
    }

    if ((sk == NULL) && (pk == NULL))
    {
        // Poplulate the public and secret keys
        EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, alg->scheme_str);
        size_t new_pk_len = mtllib_ctx->signature->length_public_key;
        size_t new_sk_len = mtllib_ctx->signature->length_secret_key;

        if ((pkey == NULL) || 
            (EVP_PKEY_get_raw_public_key(pkey, mtllib_ctx->public_key, &new_pk_len) != 1) ||
            (EVP_PKEY_get_raw_private_key(pkey, mtllib_ctx->secret_key, &new_sk_len) != 1) ||
            (new_pk_len != mtllib_ctx->signature->length_public_key) ||
            (new_sk_len != mtllib_ctx->signature->length_secret_key)) 
        {
            EVP_PKEY_free(pkey);
            LOG_ERROR("Unable to generate keys");
            return MTLLIB_MEMORY_ERROR;
        }

        EVP_PKEY_free(pkey);
        mtllib_ctx->secret_key_len = mtllib_ctx->signature->length_secret_key;
        mtllib_ctx->public_key_len = mtllib_ctx->signature->length_public_key;
    }
    else
    {
        if (sk != NULL)
        {
            // It is possible to not have the secret key info in operations like validation.
            if (sk_len == mtllib_ctx->signature->length_secret_key)
            {
                mtllib_ctx->secret_key_len = sk_len;
                memcpy(mtllib_ctx->secret_key, sk, sk_len);
            }
            else
            {
                LOG_ERROR("Private key length does not match");
                return MTLLIB_MEMORY_ERROR;
            }
        }

        if (pk != NULL)
        {
            if (pk_len == mtllib_ctx->signature->length_public_key)
            {
                mtllib_ctx->public_key_len = pk_len;
                memcpy(mtllib_ctx->public_key, pk, pk_len);
            }
            else
            {
                LOG_ERROR("Public key length does not match");
                return MTLLIB_MEMORY_ERROR;
            }
        }
        else
        {
            LOG_ERROR("No Public Key!");
            return MTLLIB_BAD_VALUE;
        }
    }
    return MTLLIB_OK;
}

/**
 * MTL Library Setup Signature Scheme Utility
 * @param lib         MTL Library Type to instantiate from
 * @param mtllib_ctx  MTL Library Context to update
 * @param sk          Byte array containing the secret key
 * @param sk_len      Length of the secret key byte array
 * @param pk          Byte array containin the public key
 * @param pk_len      Length of the public key byte array
 * @param sid         Series ID value for MTL series (NULL for new keys)
* @param pub_key      flag indicating if this is a public key or private key
 * @return MTLLIB_STATUS MTLLIB_OK on success
 */
MTLLIB_STATUS mtllib_util_setup_sig_scheme(MTL_CRYPTO_LIBRARY lib,
                                           MTLLIB_CTX *mtllib_ctx,
                                           uint8_t *sk,
                                           size_t sk_len,
                                           uint8_t *pk,
                                           size_t pk_len,
                                           SERIESID *sid,
                                           uint8_t pub_key)
{
    SERIESID *setup_sid = NULL;
    MTLLIB_STATUS setup_status = MTLLIB_OK;

    if ((mtllib_ctx == NULL) || (mtllib_ctx->algo_params == NULL))
    {
        return MTLLIB_NULL_PARAMS;
    }

    // Allocate the underlying signature scheme
    switch (lib)
    {
    case OPENSSL:
        setup_status = mtllib_util_setup_sig_scheme_openssl(mtllib_ctx, sk, sk_len, pk, pk_len);
        if(setup_status != MTLLIB_OK) {
            return setup_status;
        }
        break;
    case NONE:
    default:
        return MTLLIB_BAD_ALGORITHM;
    }

    if (sid == NULL)
    {
        setup_sid = calloc(1, sizeof(SERIESID));
        setup_sid->length = 2*mtllib_ctx->algo_params->sec_param;
        if(!RAND_bytes(setup_sid->id, setup_sid->length)) {
            // Unable to get the needed randomization
            LOG_ERROR("Cannot generate new random SID");
            return MTLLIB_BAD_VALUE;            
        }
    }
    else
    {
        setup_sid = sid;
    }
    mtl_initns(&mtllib_ctx->mtl, setup_sid, pub_key);

    if (sid == NULL)
    {
        free(setup_sid);
    }

    // Select the hashing algorithm
    switch (mtllib_ctx->algo_params->hash_algo)
    {
    case HASH_SHAKE:
        if (mtl_set_scheme_functions(mtllib_ctx->mtl, mtllib_ctx->algo_params->randomize,
                                     mtl_node_set_hash_leaf_cshake,
                                     mtl_node_set_hash_int_cshake) != MTL_OK)
        {
            return MTLLIB_NULL_PARAMS;
        }
        break;
    case HASH_NONE:
    default:
        LOG_ERROR("Bad algorithm");
        return MTLLIB_BAD_ALGORITHM;
    }

    return MTLLIB_OK;
}

/**
 * MTL Library Read Bytes with Length from Buffer
 * @param buffer     Buffer to read from (and advance pointer)
 * @param buffer_len Current length of the buffer (updates after read)
 * @param dest       Destination buffer to write to
 * @param dest_len   Length of the destination buffer
 * @param max_len    Max value allowed for the num of bytes read
 * @param min_len    Min value allowed for the num of bytes read
 * @return MTLLIB_STATUS MTLLIB_OK on success
 */
MTLLIB_STATUS mtllib_util_buffer_read_bytes(uint8_t **buffer,
                                            size_t *buffer_len,
                                            uint8_t **dest,
                                            size_t *dest_len,
                                            size_t max_len,
                                            size_t min_len)
{
    size_t bytes_read = 0;
    uint32_t bytes_len = 0;
    uint8_t *buffer_ptr = NULL;
    uint8_t *dest_value = NULL;

    if ((buffer == NULL) || (buffer_len == NULL) ||
        (*buffer == NULL) || (dest == NULL) || (dest_len == NULL))
    {
        LOG_ERROR("NULL parameters!");
        return MTLLIB_NULL_PARAMS;
    }

    buffer_ptr = *buffer;
    *dest_len = 0;
    *dest = NULL;

    if ((*buffer_len < 4) || (max_len < min_len))
    {
        LOG_ERROR("Buffer is invalid!");
        return MTLLIB_BAD_VALUE;
    }

    bytes_read += bytes_to_uint32(buffer_ptr, &bytes_len);
    buffer_ptr += 4;
    if ((bytes_len > max_len) || (bytes_len < min_len))
    {
        LOG_ERROR("Buffer length value is invalid!");
        return MTLLIB_BAD_VALUE;
    }

    if (*buffer_len < bytes_len + 4)
    {
        LOG_ERROR("Buffer error");
        return MTLLIB_BAD_VALUE;
    }

    // Add one byte so that it is null terminated
    // for later comparisons (if string, etc...)
    if (bytes_len > 0)
    {
        dest_value = calloc(1, bytes_len + 1);
        if (dest_value == NULL)
        {
            LOG_ERROR("Cannot allocate buffer!");
            return MTLLIB_NULL_PARAMS;
        }
        memcpy(dest_value, buffer_ptr, bytes_len);
        bytes_read += bytes_len;
    }
    else
    {
        dest_value = NULL;
    }

    *buffer_len -= 4 + bytes_len;
    *buffer += 4 + bytes_len;
    *dest_len = bytes_read;
    *dest = dest_value;
    return MTLLIB_OK;
}

/**
 * MTL Library Write Bytes with Length to Buffer
 * @param buffer     Buffer to read from (and advance pointer)
 * @param buffer_len Current length of the buffer (updates after read)
 * @param src        Source buffer to read from
 * @param src_len    Length of the source buffer
 * @param max_len    Max value allowed for the num of bytes read
 * @param min_len    Min value allowed for the num of bytes read
 * @return MTLLIB_STATUS MTLLIB_OK on success
 */
MTLLIB_STATUS mtllib_util_buffer_write_bytes(uint8_t **buffer,
                                             size_t *buffer_len,
                                             uint8_t *src,
                                             size_t src_len,
                                             size_t max_len,
                                             size_t min_len)
{
    if ((buffer == NULL) || (buffer_len == NULL) || (src == NULL))
    {
        return MTLLIB_NULL_PARAMS;
    }

    if ((src_len > max_len) || (src_len < min_len) ||
        (max_len < min_len))
    {
        LOG_ERROR("Invalid parameter length");
        return MTLLIB_BAD_VALUE;
    }
    BUFFER_VERIFY_LENGTH(*buffer_len, 4, NULL);
    uint32_to_bytes(*buffer, src_len);
    *buffer += 4;
    *buffer_len -= 4;

    memcpy(*buffer, src, src_len);
    *buffer += src_len;
    *buffer_len -= src_len;

    return MTLLIB_OK;
}

static MTLLIB_STATUS mtllib_util_verify_openssl(MTLLIB_CTX *ctx, const uint8_t *sig, size_t sig_len, const uint8_t *msg, size_t msg_len) {
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    OSSL_PARAM params[2] = {OSSL_PARAM_END, OSSL_PARAM_END};
    MTLLIB_STATUS status = MTLLIB_BOGUS_CRYPTO;

    if (MTL_SIGNING_CTX_STR_LEN > 0) {
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                        (void *)MTL_SIGNING_CTX_STR, MTL_SIGNING_CTX_STR_LEN);
    }

    pkey = EVP_PKEY_new_raw_public_key_ex(NULL, ctx->signature->method_name, NULL, ctx->public_key, ctx->signature->length_public_key);

    if ((pkey != NULL) &&
        ((pctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL)) != NULL) &&
        ((sig_alg = EVP_SIGNATURE_fetch(NULL, ctx->signature->method_name, NULL)) != NULL) && 
        (EVP_PKEY_verify_message_init(pctx, sig_alg, params) == 1) &&
        (EVP_PKEY_verify(pctx, sig, sig_len, msg, msg_len) == 1)) 
    {
        status = MTLLIB_OK;
    }
    EVP_SIGNATURE_free(sig_alg);
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(pkey);
    return status;
}

static MTLLIB_STATUS mtllib_util_sign_openssl(MTLLIB_CTX *ctx, uint8_t *sig, size_t *sig_len, const uint8_t *msg, size_t msg_len) {
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_SIGNATURE *sig_alg = NULL;
    OSSL_PARAM params[2] = {OSSL_PARAM_END, OSSL_PARAM_END};
    size_t out_len;
    MTLLIB_STATUS status = MTLLIB_BOGUS_CRYPTO;

    out_len = ctx->signature->length_signature;
    if (MTL_SIGNING_CTX_STR_LEN > 0) {
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                        (void *)MTL_SIGNING_CTX_STR, MTL_SIGNING_CTX_STR_LEN);
    }
    pkey = EVP_PKEY_new_raw_private_key_ex(NULL, ctx->signature->method_name, NULL, ctx->secret_key, ctx->signature->length_secret_key);

    if ((pkey != NULL) &&
        ((pctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL)) != NULL) &&
        ((sig_alg = EVP_SIGNATURE_fetch(NULL, ctx->signature->method_name, NULL)) != NULL) && 
        (EVP_PKEY_sign_message_init(pctx, sig_alg, params) == 1) &&
        (EVP_PKEY_sign(pctx, sig, &out_len, msg, msg_len) == 1)) 
    {
        *sig_len = out_len;
        status = MTLLIB_OK;
    }
    EVP_SIGNATURE_free(sig_alg);
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(pkey);
    return status;
}

/**
 * Function that routes to crypto library to use for sign.
 * @param ctx       MTL Library Context to use
 * @param sig       Byte array containing signature
 * @param sig_len   Length of signature array
 * @param msg       Byte array containing message
 * @param msg_len   Length of message
 */
MTLLIB_STATUS mtllib_util_sign(MTLLIB_CTX *ctx, uint8_t *sig, size_t *sig_len, const uint8_t *msg, size_t msg_len) {
    if ((ctx == NULL) || (ctx->algo_params == NULL) || (ctx->signature == NULL) || (ctx->secret_key == NULL) ||
        (sig == NULL) || (sig_len == NULL) || ((msg == NULL) && (msg_len != 0)))
    {
        return MTLLIB_NULL_PARAMS;
    }

    switch(ctx->algo_params->library)
    {
        case OPENSSL:
            return mtllib_util_sign_openssl(ctx, sig, sig_len, msg, msg_len);
        case NONE:
        default:
            return MTLLIB_BAD_ALGORITHM;
    }

}

/**
 * Function that routes to crypto library to use for verify.
 * @param ctx       MTL Library Context to use
 * @param sig       Byte array containing signature
 * @param sig_len   Length of signature array
 * @param msg       Byte array containing message
 * @param msg_len   Length of message
 */
MTLLIB_STATUS mtllib_util_verify(MTLLIB_CTX *ctx, uint8_t *sig, size_t sig_len, const uint8_t *msg, size_t msg_len) {
    if ((ctx == NULL) || (ctx->algo_params == NULL) || (ctx->signature == NULL) || (ctx->public_key == NULL) ||
        (sig == NULL) || ((msg == NULL) && (msg_len != 0)))
    {
        return MTLLIB_NULL_PARAMS;
    }

    switch(ctx->algo_params->library)
    {
        case OPENSSL:
            return mtllib_util_verify_openssl(ctx, sig, sig_len, msg, msg_len);
        case NONE:
        default:
            return MTLLIB_BAD_ALGORITHM;
    }

}

