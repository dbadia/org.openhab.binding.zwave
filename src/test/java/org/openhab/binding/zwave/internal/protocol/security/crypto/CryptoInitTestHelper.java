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

import static org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveSecurity0CommandClass.hexToBytes;

import java.security.SecureRandom;

import javax.crypto.spec.SecretKeySpec;

import org.openhab.binding.zwave.internal.protocol.security.ZWaveSecurityNetworkKeys;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveKeyType;

public class CryptoInitTestHelper {
    public static volatile ZWaveSecurityNetworkKeys keys;
    private static ZWaveCryptoOperations cryptoOperations;

    public static synchronized void initCryptoForTesting() {
        if (keys == null) {
            ZWaveSecurityNetworkKeys tempKeys = new ZWaveSecurityNetworkKeys();
            tempKeys.addKey(ZWaveKeyType.S0, new SecretKeySpec(hexToBytes("00000000000000000000000000000000"), "AES"));
            tempKeys.addKey(ZWaveKeyType.S2_UNAUTHENTICATED,
                    new SecretKeySpec(hexToBytes("11111111111111111111111111111111"), "AES"));
            tempKeys.addKey(ZWaveKeyType.S2_AUTHENTICATED,
                    new SecretKeySpec(hexToBytes("22222222222222222222222222222222"), "AES"));
            tempKeys.addKey(ZWaveKeyType.S2_ACCESS_CONTROL,
                    new SecretKeySpec(hexToBytes("33333333333333333333333333333333"), "AES"));
            final ZWaveCryptoDiffieHellman diffieHellmanProvider = new ZWaveCryptoDiffieHellman();
            SecureRandom prng = new SecureRandom(); // for testing, just use this since it's fast
            cryptoOperations = new ZWaveCryptoOperations(tempKeys, new ZWaveCryptoAesAeadCcm(),
                    new ZWaveCryptoAesCtrDrbg(), diffieHellmanProvider, prng);
            ZWaveCryptoOperationsFactory.setInstanceForTesting(cryptoOperations);
            keys = tempKeys;
        }
    }
}
