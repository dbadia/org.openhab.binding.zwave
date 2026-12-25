/**
 * Copyright (c) 2010-2026 Contributors to the openHAB project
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

import static org.junit.jupiter.api.Assertions.*;

import java.security.SecureRandom;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;

public class ZWaveCryptoAesCtrDrbgImplTest {
    private static final HexFormat HEX = HexFormat.of();

    @Test
    public void testKnownAnswer() throws Exception {
        // Same vector as ZWaveCryptoAesCtrDrbgEngineTest.testCtrDrbg (ctr-drbg.js test data)
        byte[] entropy = HEX.parseHex("bacfa8c486ac1b6f74d0f560e647e68972b7d18d256ad7fa5552fa8a5769519d");
        byte[] personalizationString = HEX.parseHex("8bece5005a4cdcfa855d597b2590eeb38b35b2e7a90d55ca8c8a2507d4a182ff");
        SecureRandom random = ZWaveCryptoAesCtrDrbgImpl.build(entropy, personalizationString, null);
        byte[] bytes = new byte[13];
        random.nextBytes(bytes);
        assertEquals("23af81e2db91cd015abac40954", HEX.formatHex(bytes));
    }

    @Test
    public void testSameEntropyGivesSameSequence() throws Exception {
        byte[] entropy = HEX.parseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        ZWaveCryptoAesCtrDrbgImpl impl = new ZWaveCryptoAesCtrDrbgImpl();
        SecureRandom a = impl.buildAesCounterModeDeterministicRandomNumberGenerator(entropy, new byte[32], false);
        SecureRandom b = impl.buildAesCounterModeDeterministicRandomNumberGenerator(entropy, new byte[32], false);
        byte[] a1 = new byte[16];
        byte[] a2 = new byte[16];
        byte[] b1 = new byte[16];
        a.nextBytes(a1);
        a.nextBytes(a2);
        b.nextBytes(b1);
        assertArrayEquals(a1, b1);
        assertFalse(java.util.Arrays.equals(a1, a2));
    }

    @Test
    public void testBuildFromEntropySource() throws Exception {
        ZWaveCryptoAesCtrDrbgImpl impl = new ZWaveCryptoAesCtrDrbgImpl();
        for (boolean predictionResistant : new boolean[] { false, true }) {
            SecureRandom random = impl.buildAesCounterModeDeterministicRandomNumberGenerator(new SecureRandom(),
                    predictionResistant);
            assertNotNull(random);
            byte[] first = new byte[16];
            byte[] second = new byte[16];
            random.nextBytes(first);
            random.nextBytes(second);
            assertFalse(java.util.Arrays.equals(first, second));
        }
    }

    @Test
    public void testRejectsWrongEntropyLength() {
        assertThrows(ZWaveCryptoException.class, () -> new ZWaveCryptoAesCtrDrbgImpl()
                .buildAesCounterModeDeterministicRandomNumberGenerator(new byte[16], new byte[32], false));
    }
}
