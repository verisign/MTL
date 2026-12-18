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
#include <stdint.h>
#include <openssl/opensslv.h>
#if !OPENSSL_VERSION_PREREQ(4, 1)
#error "mtl_provider requires OpenSSL 4.1 or newer"
#endif

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/param_build.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/proverr.h>
#include "mtllib.h"
#include "mtllib_util.h"
#include "mtl_params.h"

#define MTL_PROV_VERSION "1.3.2"
#define f(fn) (void(*))(void)(fn)

/*
 * Algorithm List
 */
#define MTL_ALG_LIST(X)            \
    X(0, "MTL-SLH-DSA-SHAKE-128s") \
    X(1, "MTL-ML-DSA-44")          \
    X(2, "MTL-ML-DSA-65")          \
    X(3, "MTL-ML-DSA-87") 

#define NAME_ENTRY(i, n) n,
static const char *const alg_names[] = {MTL_ALG_LIST(NAME_ENTRY)};
#define N_ALGS (sizeof(alg_names) / sizeof(alg_names[0]))

static MTL_ALGORITHM_PROPS *mtl_prov_props_of(size_t index)
{
    if (index >= N_ALGS)
    {
        return NULL;
    }
    return mtllib_util_get_algorithm_props((char *)alg_names[index]);
}

/*
 * Openssl Provider Context
 */
typedef struct
{
    const OSSL_CORE_HANDLE *handle;
    OSSL_ALGORITHM keymgmt[N_ALGS + 1];
    OSSL_ALGORITHM signature[N_ALGS + 1];
} MTL_PROV_CTX;

/*
 * Key object
 */
typedef struct
{
    MTL_PROV_CTX *prov_ctx;
    int index;
    uint8_t *pub;
    size_t publen;
    uint8_t sid[MTL_SID_MAX];
    size_t sidlen;
} MTL_KEY;

/**
 * MTL OpenSSL Provider - Allocate a new provider-side key object
 * @param provctx provider context pointer
 * @param index index value to capture in the key
 * @return MTL_KEY allocated object
 */
static MTL_KEY *mtl_prov_key_new(void *provctx, int index)
{
    MTL_KEY *key_ptr = OPENSSL_zalloc(sizeof(*key_ptr));
    if (key_ptr != NULL)
    {
        key_ptr->prov_ctx = provctx;
        key_ptr->index = index;
    }
    return key_ptr;
}

/**
 * MTL OpenSSL Provider - Free a provider-side key object
 * @param mtl_key_ptr pointer to the key object
 * @return None
 */
static void mtl_prov_key_free(void *mtl_key_ptr)
{
    MTL_KEY *key_ptr = mtl_key_ptr;
    if (key_ptr == NULL)
    {
        return;
    }
    OPENSSL_free(key_ptr->pub);
    OPENSSL_free(key_ptr);
}

/**
 * MTL OpenSSL Provider - Duplicate the key object
 * @param mtl_key_ptr pointer to the key object
 * @param selection unused parameter
 * @return None
 */
static void *mtl_prov_key_dup(const void *mtl_key_ptr, int selection)
{
    const MTL_KEY *key_ptr = mtl_key_ptr;
    MTL_KEY *new_key_ptr = NULL;
    (void)selection;

    if (key_ptr == NULL ||
        (new_key_ptr = mtl_prov_key_new(key_ptr->prov_ctx, key_ptr->index)) == NULL)
    {
        return NULL;
    }
    if (key_ptr->pub != NULL &&
        (new_key_ptr->pub = OPENSSL_memdup(key_ptr->pub, key_ptr->publen)) == NULL)
    {
        OPENSSL_free(new_key_ptr);
        return NULL;
    }
    new_key_ptr->publen = key_ptr->publen;
    memcpy(new_key_ptr->sid, key_ptr->sid, sizeof(new_key_ptr->sid));
    new_key_ptr->sidlen = key_ptr->sidlen;
    return new_key_ptr;
}

/**
 * MTL OpenSSL Provider - Check if a key object implements a functionality subset
 * @param mtl_key_ptr pointer to the key object
 * @param selection flags indicating which subsets to check for
 * @return 1 if has the subsets, 0 if not
 */
static int mtl_prov_key_has(const void *mtl_key_ptr, int selection)
{
    const MTL_KEY *key_ptr = mtl_key_ptr;
    if (key_ptr == NULL)
    {
        return 0;
    }
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)
    {
        return 0;
    }
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY)
    {
        return key_ptr->pub != NULL;
    }
    return 1;
}

/**
 * MTL OpenSSL Provider - Check if the target selections in key 1 and key 2 match
 * @param mtl_key_ptr_1 First key to compare
 * @param mtl_key_ptr_2 Second key to compare
 * @param selection flags indicating which subsets to check for
 * @return 1 if the subsets match, 0 if not
 */
static int mtl_prov_km_match(const void *mtl_key_ptr_1, const void *mtl_key_ptr_2, int selection)
{
    const MTL_KEY *key_ptr_1 = mtl_key_ptr_1;
    const MTL_KEY *key_ptr_2 = mtl_key_ptr_2;

    if (key_ptr_1->index != key_ptr_2->index)
    {
        return 0;
    }
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY)
    {
        if (key_ptr_1->publen != key_ptr_2->publen ||
            key_ptr_1->pub == NULL || key_ptr_2->pub == NULL ||
            CRYPTO_memcmp(key_ptr_1->pub, key_ptr_2->pub, key_ptr_1->publen) != 0)
        {
            return 0;
        }
        if (key_ptr_1->sidlen != key_ptr_2->sidlen ||
            memcpy((uint8_t *)key_ptr_1->sid, key_ptr_2->sid, key_ptr_1->sidlen) != 0)
        {
            return 0;
        }
    }
    return 1;
}

/**
 * MTL OpenSSL Provider - Key Mgmt parameter list of the gettable parameters
 *     (such as get the SID from the signature)
 */
static const OSSL_PARAM key_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_CATEGORY, NULL),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(MTL_PARAM_SID, NULL, 0),
    OSSL_PARAM_utf8_string(MTL_PARAM_ALGORITHM, NULL, 0),
    OSSL_PARAM_END};
/**
 * MTL OpenSSL Provider - Key Mgmt parameter list of the settable parameters
 *     (such as set the SID to require for the signature)
 */  
static const OSSL_PARAM key_settable[] = {
    OSSL_PARAM_END};
/**
 * MTL OpenSSL Provider - Key Mgmt parameter list that key managment import provides
 *     (such as get the SID to require for the signature)
 */       
static const OSSL_PARAM key_import_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(MTL_PARAM_SID, NULL, 0),   
    OSSL_PARAM_END};


/**
 * MTL OpenSSL Provider - Get the key management gettable parameters
 * @param ptr Unused pointer
 * @return Key management gettable pointer
 */
static const OSSL_PARAM *mtl_prov_km_gettable_params(void *ptr)
{
    (void)ptr;
    return key_gettable;
}

/**
 * MTL OpenSSL Provider - Get the key management settable parameters
 * @param ptr Unused pointer
 * @return Key management settable pointer
 */
static const OSSL_PARAM *mtl_prov_km_settable_params(void *ptr)
{
    (void)ptr;
    return key_settable;
}

/**
 * MTL OpenSSL Provider - Get the key import/export types parameters
 * @param selection flags indicating which subsets to use
 * @return Key management import types pointer
 */
static const OSSL_PARAM *mtl_prov_km_import_export_types(int selection)
{
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY)
    {
        return key_import_types;
    }
    return NULL;
}

/**
 * MTL OpenSSL Provider - Get the key management parameters
 * @param mtl_key_ptr pointer to the key object
 * @param params OPENSSL parameter structure to fill in with the parameters
 * @return 1 on success and 0 on faiure
 */
static int mtl_prov_km_get_params(void *mtl_key_ptr, OSSL_PARAM params[])
{
    MTL_KEY *key_ptr = mtl_key_ptr;
    MTL_ALGORITHM_PROPS *mtl_props = mtl_prov_props_of(key_ptr->index);
    OSSL_PARAM *ossl_param = NULL;

    if ((ossl_param = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS)) != NULL &&
        !OSSL_PARAM_set_int(ossl_param, (int)(key_ptr->publen * 8)))
    {
        return 0;
    }
    if ((ossl_param = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS)) != NULL &&
        !OSSL_PARAM_set_int(ossl_param, mtl_props->sec_param * 8))
    {
        return 0;
    }  
    if ((ossl_param = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_CATEGORY)) != NULL &&
            !OSSL_PARAM_set_int(ossl_param, (int)mtl_props->sec_category))
    {
        return 0;
    }  
    if ((ossl_param = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL &&
        key_ptr->pub != NULL &&
        !OSSL_PARAM_set_octet_string(ossl_param, key_ptr->pub, key_ptr->publen))
    {
        return 0;
    }
    if ((ossl_param = OSSL_PARAM_locate(params, MTL_PARAM_SID)) != NULL &&
        key_ptr->sidlen != 0 &&
        !OSSL_PARAM_set_octet_string(ossl_param, key_ptr->sid, key_ptr->sidlen))
    {
        return 0;
    }
    if ((ossl_param = OSSL_PARAM_locate(params, MTL_PARAM_ALGORITHM)) != NULL &&
        !OSSL_PARAM_set_utf8_string(ossl_param, alg_names[key_ptr->index]))
    {
        return 0;
    }

    return 1;
}

/**
 * MTL OpenSSL Provider - Set parameters for the key management 
 * @param mtl_key_ptr pointer to the key object
 * @param params OPENSSL parameter structure to fill in with the parameters
 * @return 1 on success and 0 on faiure
 */
static int mtl_prov_km_set_params(void *mtl_key_ptr, const OSSL_PARAM params[])
{
    (void)mtl_key_ptr;
    (void)params;

    return 1;
}

/**
 * MTL OpenSSL Provider - Check if the hash function for the MTL key & provider is available
 * @param pr MTL algorithm properties for the desired scheme
 * @return 1 on success and 0 on faiure
 */
static int mtl_prov_hash_available(const MTL_ALGORITHM_PROPS *mtl_props)
{
    char *name = NULL;
    EVP_MD *md = NULL;
    
    if (mtl_props->hash_algo == HASH_SHAKE)
    {
        name = "SHAKE-256";        
        if (mtl_props->sec_param == 16)
        {
            name = "SHAKE-128";
        }
    }
    md = EVP_MD_fetch(NULL, name, NULL);

    if (md == NULL)
    {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_MISSING_CONFIG_DATA,
                       "mtllib needs %s form a provider active in the default "
                       "library context (e.g. activate the 'default' provider)",
                       name);
        return 0;
    }
    EVP_MD_free(md);
    return 1;
}

/**
 * MTL OpenSSL Provider - Check if OSSL has function for the MTL key & provider is available to import
 * @param pr MTL algorithm properties for the desired scheme
 * @return 1 on success and 0 on faiure
 */
static int mtl_prov_km_import(void *mtl_key_ptr, int selection, const OSSL_PARAM params[])
{
    MTL_KEY *key_ptr = mtl_key_ptr;
    const OSSL_PARAM *ossl_param = NULL;
    MTL_ALGORITHM_PROPS *mtl_props = NULL;
    const void *buf = NULL;
    size_t key_str_len = 0;

    if (key_ptr == NULL || (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0)
    {
      return 0;
    }
    mtl_props = mtl_prov_props_of(key_ptr->index);
    if ((ossl_param = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY)) == NULL ||
        !OSSL_PARAM_get_octet_string_ptr(ossl_param, &buf, &key_str_len))
    {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    if (key_str_len != mtl_props->pk_len)
    {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH,
                       "expected %zu bytes, got %zu", mtl_props->pk_len, key_str_len);
        return 0;
    }
    if (!mtl_prov_hash_available(mtl_props))
        return 0;
    OPENSSL_free(key_ptr->pub);
    if ((key_ptr->pub = OPENSSL_memdup(buf, key_str_len)) == NULL)
        return 0;
    key_ptr->publen = key_str_len;
    return mtl_prov_km_set_params(key_ptr, params);
}

/**
 * MTL OpenSSL Provider - Check if OSSL has function for the MTL key & provider is available to export
 * @param pr MTL algorithm properties for the desired scheme
 * @return 1 on success and 0 on faiure
 */
static int mtl_prov_km_export(void *mtl_key_ptr, int selection, OSSL_CALLBACK *cb, void *arg)
{
    MTL_KEY *key_ptr = mtl_key_ptr;
    OSSL_PARAM_BLD *ossl_param = NULL;
    OSSL_PARAM *out = NULL;
    int status = 0;

    if (key_ptr == NULL || key_ptr->pub == NULL || 
        (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0)
    {
        return 0;
    }
    if ((ossl_param = OSSL_PARAM_BLD_new()) == NULL)
    {
        return 0;
    }
    if (OSSL_PARAM_BLD_push_octet_string(ossl_param, OSSL_PKEY_PARAM_PUB_KEY, key_ptr->pub, key_ptr->publen) && 
        (key_ptr->sidlen == 0 || OSSL_PARAM_BLD_push_octet_string(ossl_param, MTL_PARAM_SID, key_ptr->sid, key_ptr->sidlen)) && 
        (out = OSSL_PARAM_BLD_to_param(ossl_param)) != NULL)
    {
        status = cb(out, arg);
        OSSL_PARAM_free(out);
    }
    OSSL_PARAM_BLD_free(ossl_param);
    return status;
}

/* Macro to build the new key for each algorithm type */
#define KM_DEFS(i, n) \
    static void *mtl_prov_km_new_##i(void *pc) { return mtl_prov_key_new(pc, i); }
MTL_ALG_LIST(KM_DEFS)

/* Table for key management functions that includes a new key for each algorithm type */
#define KM_TABLE(i, n)                                                                    \
    static const OSSL_DISPATCH mtl_prov_km_fns_##i[] = {                                  \
        {OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))mtl_prov_km_new_##i},                     \
        {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))mtl_prov_key_free},                      \
        {OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))mtl_prov_key_dup},                        \
        {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))mtl_prov_key_has},                        \
        {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))mtl_prov_km_match},                     \
        {OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))mtl_prov_km_get_params},           \
        {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))mtl_prov_km_gettable_params}, \
        {OSSL_FUNC_KEYMGMT_SET_PARAMS, (void (*)(void))mtl_prov_km_set_params},           \
        {OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS, (void (*)(void))mtl_prov_km_settable_params}, \
        {OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))mtl_prov_km_import},                   \
        {OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))mtl_prov_km_import_export_types},\
        {OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))mtl_prov_km_export},                   \
        {OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))mtl_prov_km_import_export_types},\
        OSSL_DISPATCH_END};
MTL_ALG_LIST(KM_TABLE)

/* MTL key management macro to provide tales with all the key per algorithm type */
#define KM_PTR(i, n) mtl_prov_km_fns_##i,
static const OSSL_DISPATCH *const km_tables[] = {MTL_ALG_LIST(KM_PTR)};

/*
 * MTL Signature structure with context and param variables (verify only)
 */
typedef struct
{
    MTL_PROV_CTX *prov_ctx;
    MTL_KEY *key;
    uint8_t *ladder;
    size_t ladder_len;
    uint8_t *ctxstr;
    size_t ctxstr_len;
    uint8_t *msg;
    size_t msg_len;
    uint8_t *sig;
    size_t siglen;
    int have_results;
    int last_condensed;
    size_t condensed_len;
    uint64_t leaf_index;
    int ladder_supplied;
    int last_status;
} MTL_SIG;

/**
 * MTL OpenSSL Provider - Allocate a block of memory and copy the buffer in
 * @param ptr         pointer to buffer
 * @param num_bytes   number of bytes to duplicate
 * @return NULL on failure
 */
static uint8_t *mtl_prov_dupmem(const void *ptr, size_t num_bytes)
{
    if (num_bytes == 0) {
        return NULL;
    }
    return OPENSSL_memdup(ptr, num_bytes);
}

/**
 * MTL OpenSSL Provider - Signature provider create new context
 * @param mtl_sig_ptr   provider context pointer
 * @param propq         unused property query string
 * @return NULL on failure
 */
static void *mtl_prov_sig_newctx(void *mtl_sig_ptr, const char *propq)
{
    MTL_SIG *c = OPENSSL_zalloc(sizeof(*c));
    (void)propq;

    if (c != NULL)
    {
        c->prov_ctx = mtl_sig_ptr;
    }
    return c;
}

/**
 * MTL OpenSSL Provider - Signature provider free context
 * @param mtl_sig_ptr  provider context pointer
 * @return None
 */
static void mtl_prov_sig_freectx(void *mtl_sig_ptr)
{
    MTL_SIG *mtl_sig = mtl_sig_ptr;
    if (mtl_sig == NULL)
    {
        return;
    }
    OPENSSL_free(mtl_sig->ladder);
    OPENSSL_free(mtl_sig->ctxstr);
    OPENSSL_free(mtl_sig->msg);
    OPENSSL_free(mtl_sig->sig);
    OPENSSL_free(mtl_sig);
}

/**
 * MTL OpenSSL Provider - Signature provider duplicate context
 * @param mtl_sig_ptr  provider context pointer
 * @return None
 */
static void *sig_dupctx(void *mtl_sig_ptr)
{
    MTL_SIG *mtl_sig = mtl_sig_ptr;
    MTL_SIG *new_mtl_sig = NULL;
    if (mtl_sig == NULL || 
        (new_mtl_sig = OPENSSL_memdup(mtl_sig, sizeof(*mtl_sig))) == NULL)
    {
        return NULL;
    }
    new_mtl_sig->ladder = mtl_prov_dupmem(mtl_sig->ladder, mtl_sig->ladder_len);
    new_mtl_sig->ctxstr = mtl_prov_dupmem(mtl_sig->ctxstr, mtl_sig->ctxstr_len);
    new_mtl_sig->msg = mtl_prov_dupmem(mtl_sig->msg, mtl_sig->msg_len);
    new_mtl_sig->sig = mtl_prov_dupmem(mtl_sig->sig, mtl_sig->siglen);
    if ((mtl_sig->ladder_len && !new_mtl_sig->ladder) ||
        (mtl_sig->ctxstr_len && !new_mtl_sig->ctxstr) ||
        (mtl_sig->msg_len && !new_mtl_sig->msg) ||
        (mtl_sig->siglen && !new_mtl_sig->sig))
    {
        mtl_prov_sig_freectx(new_mtl_sig);
        return NULL;
    }
    return new_mtl_sig;
}

/**
 * MTL OpenSSL Provider - Make the public key from the context data
 * @param mtl_key_ptr  pointer to the mtl public key
 * @param sid          series ID for the key
 * @param out          pointer to allocate and populate with the public key data
 * @return MTLLIB Status (0 on ok, value if error)
 */
static MTLLIB_STATUS mtl_prov_make_pub_ctx(const MTL_KEY *mtl_key_ptr, const uint8_t *sid, MTLLIB_CTX **out)
{
    MTLLIB_BUFFER *mtl_buffer = NULL;
    MTLLIB_STATUS mtl_status;

    *out = NULL;
    if ((mtl_status = mtllib_buffer_initialize(&mtl_buffer, mtl_key_ptr->publen, mtl_key_ptr->pub)) != MTLLIB_OK)
    {
        return mtl_status;
    }
    mtl_status = mtllib_pubkey_from_buffer((char *)alg_names[mtl_key_ptr->index], out, mtl_buffer, (uint8_t *)sid);
    mtllib_buffer_free(mtl_buffer);
    return mtl_status;
}

/**
 * MTL OpenSSL Provider - Set an optional ladder to use wtih the signature (typically from cache)
 * @param mtl_sig_ptr  pointer to the mtl signature context
 * @param buffer       pointer to the ladder buffer
 * @param buffer_len   length in bytes of the ladder buffer
 * @return 1 on success or 0 on failure
 */
static int sig_set_ladder(MTL_SIG *mtl_sig_ptr, const uint8_t *buffer, size_t buffer_len)
{
    MTLLIB_CTX *mtl_ctx = NULL;
    MTLLIB_BUFFER *mtl_buffer = NULL;
    uint8_t zero_sid[MTL_SID_MAX] = {0};
    MTLLIB_STATUS mtl_status;
    uint8_t *ladder_copy = NULL;

    if (buffer_len == 0)
    {
        OPENSSL_free(mtl_sig_ptr->ladder);
        mtl_sig_ptr->ladder = NULL;
        mtl_sig_ptr->ladder_len = 0;
        return 1;
    }
    if (mtl_sig_ptr->key == NULL || mtl_sig_ptr->key->pub == NULL)
    {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    if ((mtl_status = mtl_prov_make_pub_ctx(mtl_sig_ptr->key, zero_sid, &mtl_ctx)) != MTLLIB_OK)
    {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_KEY, "mtllib status %d", (int)mtl_status);
        return 0;
    }
    if ((mtl_status = mtllib_buffer_initialize(&mtl_buffer, buffer_len, (uint8_t *)buffer)) == MTLLIB_OK)
    {
        mtl_status = mtllib_verify_signed_ladder(mtl_ctx, mtl_buffer);
        mtllib_buffer_free(mtl_buffer);
    }
    mtllib_key_free(mtl_ctx);
    if (mtl_status != MTLLIB_OK && mtl_status != MTLLIB_OK_VALIDATED_LADDER)
    {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DATA,
                       "ladder signature rejected (mtllib status %d)", (int)mtl_status);
        return 0;
    }
    if ((ladder_copy = OPENSSL_memdup(buffer, buffer_len)) == NULL)
        return 0;
    OPENSSL_free(mtl_sig_ptr->ladder);
    mtl_sig_ptr->ladder = ladder_copy;
    mtl_sig_ptr->ladder_len = buffer_len;
    return 1;
}

/**
 * MTL OpenSSL Provider - Signature parameter list of the gettable parameters
 *     (such as get the ladder used to validate the signature)
 */  
static const OSSL_PARAM sig_gettable[] = {
    OSSL_PARAM_utf8_string(MTL_PARAM_SIG_KIND, NULL, 0),
    OSSL_PARAM_size_t(MTL_PARAM_CONDENSED_LEN, NULL),
    OSSL_PARAM_uint64(MTL_PARAM_LEAF_INDEX, NULL),
    OSSL_PARAM_utf8_string(MTL_PARAM_LADDER_SOURCE, NULL, 0),
    OSSL_PARAM_int(MTL_PARAM_LAST_STATUS, NULL),
    OSSL_PARAM_octet_string(MTL_PARAM_LADDER, NULL, 0),
    OSSL_PARAM_octet_string(MTL_PARAM_LADDER_LENGTH, NULL, 0),         
    OSSL_PARAM_END,
};

/**
 * MTL OpenSSL Provider - Signature parameter list of the settable parameters
 *     (such as set the ladder used to validate the signature)
 */ 
static const OSSL_PARAM sig_settable[] = {
    OSSL_PARAM_octet_string(MTL_PARAM_LADDER, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_SIGNATURE, NULL, 0),
    OSSL_PARAM_END,
};

/**
 * MTL OpenSSL Provider - Get the signature gettable parameters
 * @param ctx Unused context pointer
 * @param provider_ctx Unused provider context pointer
 * @return Signature gettable pointer
 */
static const OSSL_PARAM *mtl_prov_sig_gettable_ctx(void *ctx, void *provider_ctx)
{
    (void)ctx;
    (void)provider_ctx;
    return sig_gettable;
}

/**
 * MTL OpenSSL Provider - Get the signature settable parameters
 * @param ctx Unused context pointer
 * @param provider_ctx Unused provider context pointer
 * @return Signature settable pointer
 */
static const OSSL_PARAM *mtl_prov_sig_settable_ctx(void *ctx, void *provider_ctx)
{
    (void)ctx;
    (void)provider_ctx;
    return sig_settable;
}

/**
 * MTL OpenSSL Provider - Get the signature parameters
 * @param sig_ctx_ptr Signature context pointer
 * @param params OPENSSL parameter structure to fill in with the parameters
 * @return 1 on success and 0 on faiure
 */
static int mtl_prov_sig_get_ctx_params(void *sig_ctx_ptr, OSSL_PARAM params[])
{
    MTL_SIG *sig_ctx = sig_ctx_ptr; 
    OSSL_PARAM *ossl_param = NULL;

    if ((ossl_param = OSSL_PARAM_locate(params, MTL_PARAM_SIG_KIND)) != NULL && 
         sig_ctx->have_results && !OSSL_PARAM_set_utf8_string(ossl_param, sig_ctx->last_condensed ? "condensed" : "full"))
    {
        return 0;
    }
    if ((ossl_param = OSSL_PARAM_locate(params, MTL_PARAM_CONDENSED_LEN)) != NULL &&
        !OSSL_PARAM_set_size_t(ossl_param, sig_ctx->condensed_len))
    {
        return 0;
    }
    if ((ossl_param = OSSL_PARAM_locate(params, MTL_PARAM_LEAF_INDEX)) != NULL &&
        !OSSL_PARAM_set_uint64(ossl_param, sig_ctx->leaf_index))
    {
        return 0;
    }
    if ((ossl_param = OSSL_PARAM_locate(params, MTL_PARAM_LADDER_SOURCE)) != NULL && 
        sig_ctx->have_results && !OSSL_PARAM_set_utf8_string(ossl_param, sig_ctx->ladder_supplied ? "supplied" : "embedded"))
    {
        return 0;
    }
    if ((ossl_param = OSSL_PARAM_locate(params, MTL_PARAM_LADDER)) != NULL && 
        sig_ctx->ladder_len != 0 && 
        !OSSL_PARAM_set_octet_string(ossl_param, sig_ctx->ladder, sig_ctx->ladder_len))
    {
        return 0;
    }    
    if ((ossl_param = OSSL_PARAM_locate(params, MTL_PARAM_LADDER_LENGTH)) != NULL && 
        !OSSL_PARAM_set_uint64(ossl_param,  sig_ctx->ladder_len))
    {
        return 0;
    }        
    if ((ossl_param = OSSL_PARAM_locate(params, MTL_PARAM_LAST_STATUS)) != NULL &&
        !OSSL_PARAM_set_int(ossl_param, sig_ctx->last_status))
    {
        return 0;
    }
    return 1;
}

/**
 * MTL OpenSSL Provider - Set the signature parameters
 * @param sig_ctx_ptr Signature context pointer
 * @param params OPENSSL parameter structure to read from with the parameters
 * @return 1 on success and 0 on faiure
 */
static int mtl_prov_sig_set_ctx_params(void *sig_ctx_ptr, const OSSL_PARAM params[])
{
    MTL_SIG *sig_ctx = sig_ctx_ptr;
    const OSSL_PARAM *ossl_param = NULL;
    const void *buffer = NULL;
    size_t buffer_len = 0;
    uint8_t *param_copy = NULL;

    if (params == NULL)
    {
        return 1;
    }

    if ((ossl_param = OSSL_PARAM_locate_const(params, MTL_PARAM_LADDER)) != NULL)
    {
        if (!OSSL_PARAM_get_octet_string_ptr(ossl_param, &buffer, &buffer_len) ||
            !sig_set_ladder(sig_ctx, buffer, buffer_len))
        {
            return 0;
        }
    }
    if ((ossl_param = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_CONTEXT_STRING)) != NULL)
    {
        if (!OSSL_PARAM_get_octet_string_ptr(ossl_param, &buffer, &buffer_len))
        {
            return 0;
        }
        param_copy = mtl_prov_dupmem(buffer, buffer_len);
        if (buffer_len != 0 && param_copy == NULL)
        {
            return 0;
        }
        OPENSSL_free(sig_ctx->ctxstr);
        sig_ctx->ctxstr = param_copy;
        sig_ctx->ctxstr_len = buffer_len;
    }
    if ((ossl_param = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_SIGNATURE)) != NULL)
    {
        if (!OSSL_PARAM_get_octet_string_ptr(ossl_param, &buffer, &buffer_len))
        {
            return 0;
        }
        param_copy = mtl_prov_dupmem(buffer, buffer_len);
        if (buffer_len != 0 && param_copy == NULL)
        {
            return 0;
        }
        OPENSSL_free(sig_ctx->sig);
        sig_ctx->sig = param_copy;
        sig_ctx->siglen = buffer_len;
    }
    return 1;
}

/**
 * MTL OpenSSL Provider - Initalize the signature verifier
 * @param sig_ctx_ptr Signature context pointer
 * @param params OPENSSL parameter structure to read from with the parameters
 * @return 1 on success and 0 on faiure
 */
static int mtl_prov_sig_verify_init(void *sig_ctx_ptr, void *key_ptr, const OSSL_PARAM params[])
{
    MTL_SIG *sig_ctx = sig_ctx_ptr;
    if (sig_ctx == NULL)
    {
        return 0;
    }
    if (key_ptr != NULL)
    {
        sig_ctx->key = key_ptr;
    }
    if (sig_ctx->key == NULL || sig_ctx->key->pub == NULL)
    {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    sig_ctx->have_results = 0;
    OPENSSL_free(sig_ctx->msg);
    sig_ctx->msg = NULL;
    sig_ctx->msg_len = 0;
    OPENSSL_free(sig_ctx->sig);
    sig_ctx->sig = NULL;
    sig_ctx->siglen = 0;
    return mtl_prov_sig_set_ctx_params(sig_ctx, params);
}

/**
 * MTL OpenSSL Provider - Verify a message with a given signature
 * @param sig_ctx_ptr Signature context pointer
 * @param sig Pointer to the signature buffer
 * @param siglen Length in bytes of the signature buffer
 * @param msg Pointer to the message buffer
 * @param msg_len Length in bytes of the message buffer
 * @return 1 on success and 0 on faiure
 */
static int mtl_prov_verify_core(MTL_SIG *sig_ctx_ptr, const uint8_t *sig, size_t siglen,
                           const uint8_t *msg, size_t msg_len)
{
    static uint8_t empty_msg = 0;
    const MTL_KEY *sig_ctx = sig_ctx_ptr->key;
    uint16_t hash_size = 0;
    MTLLIB_BUFFER *bsig = NULL;
    MTLLIB_BUFFER *bmsg = NULL;
    MTLLIB_BUFFER *blad = NULL;
    MTLLIB_BUFFER *bctx = NULL;
    MTLLIB_CTX *mctx = NULL;
    SERIESID sid;
    MTL_INDEX leaf = 0;
    size_t condensed_len= 0;
    size_t out_cl = 0;
    MTLLIB_STATUS mtl_status;
    int status = 0;

    sig_ctx_ptr->have_results = 0;
    sig_ctx_ptr->last_status = -1;
    // Verify the input parameters
    if (sig_ctx == NULL || sig_ctx->pub == NULL)
    {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return 0;
    }
    if (sig == NULL || siglen == 0)
    {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_SIGNATURE_SIZE);
        return 0;
    }
    if (msg == NULL)
    {
        msg = &empty_msg;
    }

    // Get the hash size for this algorithm ID
    hash_size = mtl_prov_props_of(sig_ctx->index)->sec_param;

    // Initalize the MTLLIB buffers for the signature and message
    if (mtllib_buffer_initialize(&bsig, siglen, (uint8_t *)sig) != MTLLIB_OK ||
        mtllib_buffer_initialize(&bmsg, msg_len, (uint8_t *)msg) != MTLLIB_OK)
    {
        mtllib_key_free(mctx);
        mtllib_buffer_free(bsig);
        mtllib_buffer_free(bmsg);
        mtllib_buffer_free(blad);
        mtllib_buffer_free(bctx);
        return status;        
    }

    // Get the length of the condensed signature
    // Which also defines where the signed ladder starts if it exists
    condensed_len = mtllib_sig_buffer_condensed_sig_len(bsig, hash_size);
    if (condensed_len == 0 || condensed_len > siglen)
    {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_SIGNATURE_SIZE);
        mtllib_key_free(mctx);
        mtllib_buffer_free(bsig);
        mtllib_buffer_free(bmsg);
        mtllib_buffer_free(blad);
        mtllib_buffer_free(bctx);
        return status;        
    }
    // Get the SID from the signature
    if (mtllib_sig_buffer_get_sid(bsig, hash_size, &sid) != MTLLIB_OK)
    {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_SIGNATURE_SIZE);
        mtllib_key_free(mctx);
        mtllib_buffer_free(bsig);
        mtllib_buffer_free(bmsg);
        mtllib_buffer_free(blad);
        mtllib_buffer_free(bctx);
        return status;        
    }

    // Set the flags that indicate if the signature was condensed and the length
    sig_ctx_ptr->last_condensed = (condensed_len == siglen);
    sig_ctx_ptr->condensed_len = condensed_len;

    // Get the Leaf index used in the signature
    if (mtllib_sig_buffer_get_leaf_index(bsig, hash_size, &leaf) == MTLLIB_OK)
    {
        sig_ctx_ptr->leaf_index = (uint64_t)leaf;
    }

    // Check if this is a condensed signature and there is a provided ladder
    if (sig_ctx_ptr->last_condensed && sig_ctx_ptr->ladder == NULL)
    {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_MISSING_CONFIG_DATA,
                       "condensed signature needs a signed ladder (%s)", MTL_PARAM_LADDER);
        mtllib_key_free(mctx);
        mtllib_buffer_free(bsig);
        mtllib_buffer_free(bmsg);
        mtllib_buffer_free(blad);
        mtllib_buffer_free(bctx);
        return status;        
    }
    // If there is a provided ladder create a buffer for it
    if (sig_ctx_ptr->ladder != NULL && mtllib_buffer_initialize(&blad, sig_ctx_ptr->ladder_len, sig_ctx_ptr->ladder) != MTLLIB_OK)
    {
        mtllib_key_free(mctx);
        mtllib_buffer_free(bsig);
        mtllib_buffer_free(bmsg);
        mtllib_buffer_free(blad);
        mtllib_buffer_free(bctx);
        return status;        

    }
    // Create the MTL context to use for validation
    if (mtl_prov_make_pub_ctx(sig_ctx, sid.id, &mctx) != MTLLIB_OK)
    {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
        mtllib_key_free(mctx);
        mtllib_buffer_free(bsig);
        mtllib_buffer_free(bmsg);
        mtllib_buffer_free(blad);
        mtllib_buffer_free(bctx);
        return status;        
    }
    if (sig_ctx_ptr->ctxstr_len == 0)
    {
        // If no context string was provided, verify without context
        mtl_status = mtllib_verify(mctx, bmsg, bsig, blad, &out_cl);
    }
    else
    {
        // Otherwise initalize context string for verification
        if (mtllib_buffer_initialize(&bctx, sig_ctx_ptr->ctxstr_len, sig_ctx_ptr->ctxstr) != MTLLIB_OK)
        {
            mtllib_key_free(mctx);
            mtllib_buffer_free(bsig);
            mtllib_buffer_free(bmsg);
            mtllib_buffer_free(blad);
            mtllib_buffer_free(bctx);
            return status;        
        } 
        // And verify with a context string
        mtl_status= mtllib_verify_with_ctx_str(mctx, bmsg, bctx, bsig, blad, &out_cl);
    }
    // Save off the results from verification
    sig_ctx_ptr->last_status = (int)mtl_status;
    sig_ctx_ptr->have_results = 1;
    sig_ctx_ptr->ladder_supplied = (mtl_status == MTLLIB_OK);
    status = (mtl_status == MTLLIB_OK || mtl_status == MTLLIB_OK_VALIDATED_LADDER);

    // If verification was successful save the SID
    if (status) {
        if ((sig_ctx_ptr->key->sidlen == 0) || 
           ( memcmp(&sig_ctx_ptr->key->sid[0], &sid.id[0], sid.length) != 0)) {
                // Verified successfully so update the SID and ladder parameters
                //    to allow callers to get those values if needed for cache.
                memcpy(&sig_ctx_ptr->key->sid[0], &sid.id[0], sid.length);
                sig_ctx_ptr->key->sidlen = sid.length;
        }
    }
    // If the verification was done with a full sig (e.g. verified the ladder)
    // Then save the signed ladder for the caller to fetch if desired
    if (mtl_status == MTLLIB_OK_VALIDATED_LADDER) {
        
        // Save ladder so caller can use the value for cache, etc...
        OPENSSL_free(sig_ctx_ptr->ladder);  
        size_t csig_len = mtllib_sig_buffer_condensed_sig_len(bsig, hash_size);        
        mtllib_buffer_free(blad);

        // Create a new ladder buffer
        uint8_t *buffer_ptr = mtllib_buffer_data_ptr(bsig);
        mtllib_buffer_initialize(&blad, mtllib_buffer_in_use(bsig)-csig_len, &buffer_ptr[csig_len]);

        // Save in the context buffer
        sig_ctx_ptr->ladder_len = mtllib_buffer_in_use(blad);
        sig_ctx_ptr->ladder = OPENSSL_memdup(mtllib_buffer_data_ptr(blad), sig_ctx_ptr->ladder_len);
    }

    // Free the resources used in this handler
    mtllib_key_free(mctx);
    mtllib_buffer_free(bsig);
    mtllib_buffer_free(bmsg);
    mtllib_buffer_free(blad);
    mtllib_buffer_free(bctx);
    return status;
}

/**
 * MTL OpenSSL Provider - Verify a message with a given signature
 * @param sig_ctx_ptr Signature context pointer
 * @param sig Pointer to the signature buffer
 * @param siglen Length in bytes of the signature buffer
 * @param msg Pointer to the message buffer
 * @param msg_len Length in bytes of the message buffer
 * @return 1 on success and 0 on faiure
 */
static int mtl_prov_sig_verify(void *sig_ctx_ptr, const unsigned char *sig, size_t siglen,
                      const unsigned char *msg, size_t msg_len)
{
    return mtl_prov_verify_core(sig_ctx_ptr, sig, siglen, msg, msg_len);
}

/**
 * MTL OpenSSL Provider - Add bytes to a message to verify upon call to final
 * @param sig_ctx_ptr Signature context pointer
 * @param in Pointer to the message buffer to append
 * @param in_len Length in bytes of the message buffer to append
 * @return 1 on success and 0 on faiure
 */
static int mtl_prov_sig_verify_message_update(void *sig_ctx_ptr, const unsigned char *in, size_t in_len)
{
    MTL_SIG *sig_ctx = sig_ctx_ptr;
    uint8_t *new_msg_buffer;

    if (in_len == 0)
    {
        return 1;
    }
    if ((new_msg_buffer = OPENSSL_realloc(sig_ctx->msg, sig_ctx->msg_len + in_len)) == NULL)
    {
        return 0;
    }
    memcpy(new_msg_buffer + sig_ctx->msg_len, in, in_len);
    sig_ctx->msg = new_msg_buffer;
    sig_ctx->msg_len += in_len;
    return 1;
}

/**
 * MTL OpenSSL Provider - Verify an accumulated message with a given signature
 * @param sig_ctx_ptr Signature context pointer
 * @return 1 on success and 0 on faiure
 */
static int mtl_prov_sig_verify_message_final(void *sig_ctx_ptr)
{
    MTL_SIG *sig_ctx = sig_ctx_ptr;
    if (sig_ctx->sig == NULL)
    {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_CONFIG_DATA);
        return 0;
    }
    return mtl_prov_verify_core(sig_ctx, sig_ctx->sig, sig_ctx->siglen, sig_ctx->msg, sig_ctx->msg_len);
}

/**
 * MTL OpenSSL Provider - Initalize a verifier with a digest (but digests are not supported so must be NULL)
 * @param sig_ctx_ptr Signature context pointer
 * @param mdname String representing the digest (must be NULL)
 * @param key_ptr Pointer to the public key
 * @param params OpenSSL parameters for verification
 * @return 1 on success and 0 on faiure
 */
static int mtl_prov_sig_digest_verify_init(void *sig_ctx_ptr, const char *mdname, void *key_ptr,
                                  const OSSL_PARAM params[])
{
    if (mdname != NULL && mdname[0] != '\0')
    {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_NOT_SUPPORTED,
                       "MTL signatures do not take a digest (got \"%s\')", mdname);
        return 0;
    }
    return mtl_prov_sig_verify_init(sig_ctx_ptr, key_ptr, params);
}

/**
 * MTL OpenSSL Provider - Verify a digest verify that has had data added to it
 * @param sig_ctx_ptr Signature context pointer
 * @param sig Pointer to the signature buffer
 * @param siglen Length in bytes of the signature buffer
 * @return 1 on success and 0 on faiure
 */
static int mtl_prov_sig_digest_verify_final(void *sig_ctx_ptr, const unsigned char *sig, size_t siglen)
{
    MTL_SIG *sig_ctx = sig_ctx_ptr;
    return mtl_prov_verify_core(sig_ctx, sig, siglen, sig_ctx->msg, sig_ctx->msg_len);
}

/* Table for provider signature functions */
static const OSSL_DISPATCH sig_fns[] = {
    {OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))mtl_prov_sig_newctx},
    {OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))mtl_prov_sig_freectx},
    {OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))sig_dupctx},
    {OSSL_FUNC_SIGNATURE_VERIFY_INIT, (void (*)(void))mtl_prov_sig_verify_init},
    {OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))mtl_prov_sig_verify},
    {OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT, (void (*)(void))mtl_prov_sig_verify_init},
    {OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_UPDATE, (void (*)(void))mtl_prov_sig_verify_message_update},
    {OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_FINAL, (void (*)(void))mtl_prov_sig_verify_message_final},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (void (*)(void))mtl_prov_sig_digest_verify_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE, (void (*)(void))mtl_prov_sig_verify_message_update},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL, (void (*)(void))mtl_prov_sig_digest_verify_final},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (void (*)(void))mtl_prov_sig_verify},
    {OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void (*)(void))mtl_prov_sig_get_ctx_params},
    {OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (void (*)(void))mtl_prov_sig_gettable_ctx},
    {OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void (*)(void))mtl_prov_sig_set_ctx_params},
    {OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (void (*)(void))mtl_prov_sig_settable_ctx},
    OSSL_DISPATCH_END};

/**
 * MTL OpenSSL Provider - Verify a digest verify that has had data added to it
 * @param provctx Provider context pointer
 * @param operation_id OSSL operation to perform
 * @param no_store Unused flag that indicates if cache should be avoided 
 * @return OSSL operation context or NULL on failure
 */
static const OSSL_ALGORITHM *mtl_prov_query(void *provctx,
                                                int operation_id,
                                                int *no_store)
{
    MTL_PROV_CTX *prov_ctx = provctx;
    *no_store = 0;
    switch (operation_id)
    {
        case OSSL_OP_KEYMGMT:
            return prov_ctx->keymgmt;
        case OSSL_OP_SIGNATURE:
            return prov_ctx->signature;
    }
    return NULL;
}

/* Table for get provider parameters */
static const OSSL_PARAM prov_gettable[] = {
    OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_NAME, NULL, 0),
    OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_VERSION, NULL, 0),
    OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_BUILDINFO, NULL, 0),
    OSSL_PARAM_int(OSSL_PROV_PARAM_STATUS, NULL),
    OSSL_PARAM_END};

/**
 * MTL OpenSSL Provider - Get the provider gettable parameters
 * @param provctx Unused context pointer
 * @return Provider gettable pointer
 */
static const OSSL_PARAM *mtl_prov_gettable_params(void *provctx)
{
    (void)provctx;
    return prov_gettable;
}

/**
 * MTL OpenSSL Provider - Get the provider gettable parameters
 * @param ctx Unused context pointer
 * @return Provider gettable pointer
 */
static int mtl_prov_get_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *ossl_param = NULL;
    (void)provctx;

    if ((ossl_param = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME)) != NULL &&
         !OSSL_PARAM_set_utf8_ptr(ossl_param, "MTL Verification Provider"))
        {
            return 0;
        }
    if ((ossl_param = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION)) != NULL &&
        !OSSL_PARAM_set_utf8_ptr(ossl_param, MTL_PROV_VERSION))
        {
            return 0;
        }
    if ((ossl_param = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO)) != NULL &&
        !OSSL_PARAM_set_utf8_ptr(ossl_param, "mtl-provider " MTL_PROV_VERSION))
        {
            return 0;
        }
    if ((ossl_param = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS)) != NULL &&
        !OSSL_PARAM_set_int(ossl_param, 1))
        {
            return 0;
        }
    return 1;
}

/**
 * MTL OpenSSL Provider - Free the MTL provider
 * @param prov_ctx_ptr Provider context pointer
 * @return None
 */
static void mtl_teardown(void *prov_ctx_ptr)
{
    MTL_PROV_CTX *prov_ctx = prov_ctx_ptr;
    OPENSSL_free(prov_ctx);
}

/* Table for MTL provider dispatch functions */
static const OSSL_DISPATCH mtl_dispatch[] = {
    {OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))mtl_teardown},
    {OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, (void (*)(void))mtl_prov_gettable_params},
    {OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))mtl_prov_get_params},
    {OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))mtl_prov_query},
    OSSL_DISPATCH_END};

/**
 * MTL OpenSSL Provider - Main entry point (initialzier function)
 * @param handle Pointer to the openssl instance handle
 * @param in OpenSSL provided function pointers for the provider 
 * @param out Provider implemented function pointers
 * @param prov_ctx_ptr Optiona pointer that stores the provider state if desired
 * @return 1 on success, 0 otherwise
 */
OPENSSL_EXPORT int OSSL_provider_init(const OSSL_CORE_HANDLE *handle,
                                      const OSSL_DISPATCH *in,
                                      const OSSL_DISPATCH **out,
                                      void **prov_ctx_ptr)
{
    MTL_PROV_CTX *prov_ctx = OPENSSL_zalloc(sizeof(*prov_ctx));
    size_t i = 0;
    size_t algo = 0;
    (void)in;
    if (prov_ctx == NULL)
    {
        return 0;
    }
    prov_ctx->handle = handle;

    for (i = 0; i < N_ALGS; i++)
    {
        MTL_ALGORITHM_PROPS *mtl_props = mtl_prov_props_of((int)i);
        if (mtl_props == NULL)
        {
            continue;
        }

        prov_ctx->keymgmt[algo].algorithm_names = alg_names[i];
        prov_ctx->keymgmt[algo].property_definition = "provider=mtl";
        prov_ctx->keymgmt[algo].implementation = km_tables[i];
        prov_ctx->keymgmt[algo].algorithm_description = "MTL public key management";
        prov_ctx->signature[algo].algorithm_names = alg_names[i];
        prov_ctx->signature[algo].property_definition = "provider=mtl";
        prov_ctx->signature[algo].implementation = sig_fns;
        prov_ctx->signature[algo].algorithm_description = "MTL signature verifier";
        algo++;
    }
    *prov_ctx_ptr = prov_ctx;
    *out = mtl_dispatch;
    return 1;
}