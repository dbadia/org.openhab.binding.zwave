/*
 * Copyright (c) 2010-2025 Contributors to the openHAB project
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0
 *
 * SPDX-License-Identifier: EPL-2.0
 */

package org.openhab.binding.zwave.internal.protocol.security.crypto;

import java.util.Arrays;

import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.CCMBlockCipher;
import org.bouncycastle.crypto.modes.CCMModeCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * As of Java 21, the default JCE provider does not support AES CCM for some reason.
 * So we use Bouncy Castle
 *
 * @author Dave Badia
 *
 */
class ZWaveCryptoAesAeadCcm {
    private static final Logger logger = LoggerFactory.getLogger(ZWaveCryptoAesAeadCcm.class);

    /**
     * 3.6.4.4.1 CCM profile CC:009F.01.00.11.006
     * The Length field MUST be 2 bytes long (L = 2 bytes)
     */
    private static final int AES_CCM_LENGTH_BITS = 2 * 8;
    /**
     * 3.6.4.4.1 CCM profile CC:009F.01.00.11.006
     * The Authentication tag length MUST be 8 bytes (M = 8 bytes). L is implied by the 13 byte nonce (L = 15 - N)
     */
    private static final int AES_CCM_TAG_LENGTH_BYTES = 8;
    private static final int AES_CCM_TAG_LENGTH_BITS = AES_CCM_TAG_LENGTH_BYTES * 8;
    /**
     * 3.6.4.4.1 CCM profile CC:009F.01.00.11.006
     * The Nonce length MUST be 13 bytes (N = 13 bytes)
     */
    private static final int AES_CCM_NONCE_LENGTH = 13;

    public int computeAesCcmOutputSize(int plaintextLength, byte[] nonce, byte[] additionalAuthenticationData) {
        return plaintextLength + AES_CCM_TAG_LENGTH_BYTES;
    }

    public byte[] performAesCcmCrypt(boolean encrypt, byte[] inputBytes, byte[] keyBytes, byte[] nonce,
            byte[] additionalAuthenticationData) throws ZWaveCryptoException {
        logger.debug("performAesCcm encrypt={} inputBytes={} nonce={} aad={}", encrypt, Arrays.toString(inputBytes),
                Arrays.toString(nonce), Arrays.toString(additionalAuthenticationData));

        if (nonce.length != AES_CCM_NONCE_LENGTH) {
            // The Nonce length MUST be 13 bytes (N = 13 bytes)
            throw new ZWaveCryptoException(
                    "Nonce length must be " + AES_CCM_NONCE_LENGTH + " bytes per spec but found " + nonce.length);
        }
        // CCMParameters is deprecated
        AEADParameters params = new AEADParameters(new KeyParameter(keyBytes), AES_CCM_TAG_LENGTH_BITS, nonce,
                additionalAuthenticationData);
        CCMModeCipher cipher = CCMBlockCipher.newInstance(AESEngine.newInstance());
        cipher.init(encrypt, params);
        byte[] outputBytes = new byte[cipher.getOutputSize(inputBytes.length)];
        int outputLen = cipher.processBytes(inputBytes, 0, inputBytes.length, outputBytes, 0);
        try {
            cipher.doFinal(outputBytes, outputLen);
            logger.debug("performAesCcm complete encrypt={} inputBytes={} nonce={} aad={} outputBytes={}", encrypt,
                    Arrays.toString(inputBytes), Arrays.toString(nonce), Arrays.toString(additionalAuthenticationData),
                    Arrays.toString(outputBytes));
            return outputBytes;
        } catch (InvalidCipherTextException | IllegalStateException e) {
            throw new ZWaveCryptoException("Error during AES CCM decryption: " + e.toString(), e);
        }
    }
}
