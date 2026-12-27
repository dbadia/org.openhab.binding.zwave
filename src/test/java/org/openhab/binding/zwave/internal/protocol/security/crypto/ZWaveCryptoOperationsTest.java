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

import static org.junit.jupiter.api.Assertions.*;

import java.security.SecureRandom;
import java.util.HexFormat;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

public class ZWaveCryptoOperationsTest {
    private static final HexFormat HEX = HexFormat.of();

    @BeforeAll
    public static void beforeAll() {
        CryptoInitTestHelper.initCryptoForTesting();
    }

    @Test
    public void testComputeCmac() throws Exception {
        // Test vector taken from
        // https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_CMAC.pdf
        SecretKey key = ZWaveCryptoOperationsFactory.getCryptoProvider()
                .buildAESKeyFromBytes(HEX.parseHex("2B7E151628AED2A6ABF7158809CF4F3C"));
        byte[] plaintext = HEX.parseHex("6BC1BEE22E409F96E93D7E117393172A");
        byte[] actual = ZWaveCryptoOperations.performAesCmac(key, plaintext);
        assertEquals(16, actual.length);
        assertEquals("070A16B46B4D4144F79BDD9DD04A287C".toLowerCase(), HEX.formatHex(actual));
    }

    @Test
    public void testComputeMei() throws Exception {
        SecretKey noncePrkKey = ZWaveCryptoOperationsFactory.getCryptoProvider()
                .buildAESKeyFromBytes(HEX.parseHex("6713a485315e7960f918714a4ec0541c"));
        byte[] actual = ZWaveCryptoOperationsFactory.getCryptoProvider().computeMei(noncePrkKey);
        assertEquals("bacfa8c486ac1b6f74d0f560e647e68972b7d18d256ad7fa5552fa8a5769519d".toLowerCase(),
                HEX.formatHex(actual));
    }

    @Test
    public void testSpanNonceFromNetworkKeyPersonalizationString() throws Exception {
        // zwave-js vectors: NoncePRK -> MEI, network key -> PersonalizationString, then the first SPAN
        ZWaveCryptoAesCtrDrbg ctrDrbg = new ZWaveCryptoAesCtrDrbg();
        SecretKey key = new SecretKeySpec(HEX.parseHex("6713a485315e7960f918714a4ec0541c"), "AES");
        byte[] mei = ZWaveCryptoOperationsFactory.getCryptoProvider().computeMei(key);
        byte[] personalizationString = ZWaveCryptoOperations.deriveNetworkKeys(key).personalizationString();
        SecureRandom span = ctrDrbg.buildAesCounterModeDeterministicRandomNumberGenerator(mei, personalizationString,
                false);
        byte[] nonce = new byte[13];
        span.nextBytes(nonce);
        assertEquals("23af81e2db91cd015abac40954", HEX.formatHex(nonce));
    }

    @Test
    public void testInstantiateSpanUsesPersonalizationString() throws Exception {
        ZWaveCryptoOperations ops = new ZWaveCryptoOperations(null, null, new ZWaveCryptoAesCtrDrbg(), null, null);
        byte[] senderEi = HEX.parseHex("00112233445566778899aabbccddeeff");
        byte[] receiverEi = HEX.parseHex("ffeeddccbbaa99887766554433221100");
        byte[] psA = new byte[32];
        byte[] psB = new byte[32];
        psB[0] = 1;
        byte[] a1 = new byte[13];
        byte[] a2 = new byte[13];
        byte[] b = new byte[13];
        ops.instantiateSpan(senderEi, receiverEi, psA).nextBytes(a1);
        ops.instantiateSpan(senderEi, receiverEi, psA).nextBytes(a2);
        ops.instantiateSpan(senderEi, receiverEi, psB).nextBytes(b);
        assertArrayEquals(a1, a2);
        assertFalse(java.util.Arrays.equals(a1, b));
    }
}
