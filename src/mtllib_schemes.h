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
#ifndef __MTL_LIB_SCHEMES_H__
#define __MTL_LIB_SCHEMES_H__

#include <stddef.h>
#include <stdint.h>
#include <openssl/obj_mac.h>
#include "mtllib.h"

// Flag definition that indicates if randomization is desired.


MTL_ALGORITHM_PROPS sig_algos[] = {
    {"MTL-SLH-DSA-SHAKE-128s", 16, '\0', HASH_SHAKE, RANDOMIZER_SAMPLED , OPENSSL, LN_SLH_DSA_SHAKE_128s, 32, 64, 7856, 1},
    {"MTL-ML-DSA-44", 16, '\0', HASH_SHAKE, RANDOMIZER_SAMPLED , OPENSSL, LN_ML_DSA_44, 1312, 2560, 2420, 1},
    {"MTL-ML-DSA-65", 16, '\0', HASH_SHAKE, RANDOMIZER_SAMPLED , OPENSSL, LN_ML_DSA_65, 1952, 4032, 3309, 1},
    {"MTL-ML-DSA-87", 16, '\0', HASH_SHAKE, RANDOMIZER_SAMPLED , OPENSSL, LN_ML_DSA_87, 2592, 4896, 4627, 1},
    {NULL, 0, '\0', HASH_NONE, RANDOMIZER_PRF, NONE, "", 0, 0, 0, 0}};

#endif // __MTL_SCHEMES_H__
