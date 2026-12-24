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
package org.openhab.binding.zwave.internal.protocol.commandclass.impl;

import static org.junit.jupiter.api.Assertions.*;

import java.util.HexFormat;
import java.util.Map;

import org.junit.jupiter.api.Test;

public class CommandClassSecurity2V1ParseTest {
    private static final HexFormat HEX = HexFormat.of();

    @Test
    public void testParseTransferEndKeyRequestComplete() {
        Map<String, Object> response = CommandClassSecurity2V1.parseTransferEnd(2, HEX.parseHex("9f0c01"));
        assertEquals(Boolean.TRUE, response.get("KEY_REQUEST_COMPLETE"));
        assertEquals(Boolean.FALSE, response.get("KEY_VERIFIED"));
    }

    @Test
    public void testParseTransferEndKeyVerified() {
        Map<String, Object> response = CommandClassSecurity2V1.parseTransferEnd(2, HEX.parseHex("9f0c02"));
        assertEquals(Boolean.FALSE, response.get("KEY_REQUEST_COMPLETE"));
        assertEquals(Boolean.TRUE, response.get("KEY_VERIFIED"));
    }

    @Test
    public void testParsePublicKeyReport() {
        // From a real PUBLIC_KEY_REPORT sent by a joining node
        String publicKey = "b27311ab2257c3f74ddfb980da7b37a683c96831986e5a9c275faea52b8b7f01";
        Map<String, Object> response = CommandClassSecurity2V1.parsePublicKeyReport(2,
                HEX.parseHex("9f0800" + publicKey));
        assertEquals(false, response.get("INCLUDING_NODE"));
        assertArrayEquals(HEX.parseHex(publicKey), (byte[]) response.get("NODE_PUBLIC_KEY_BYTES"));
    }

    @Test
    public void testParseNonceReportSequenceNumberIsUnsignedInt() {
        Map<String, Object> response = CommandClassSecurity2V1.parseNonceReport(2, HEX.parseHex("9f029100"));
        assertEquals(Integer.valueOf(0x91), response.get("SEQUENCE_NUMBER"));
        int sequenceNumber = (int) response.get("SEQUENCE_NUMBER");
        assertEquals(145, sequenceNumber);
    }

    @Test
    public void testParseNonceReportOutOfSyncFlags() {
        Map<String, Object> mpanOnly = CommandClassSecurity2V1.parseNonceReport(2, HEX.parseHex("9f020102"));
        assertEquals(Boolean.FALSE, mpanOnly.get("SOS"));
        assertEquals(Boolean.TRUE, mpanOnly.get("MOS"));

        Map<String, Object> both = CommandClassSecurity2V1.parseNonceReport(2,
                HEX.parseHex("9f020203" + "00112233445566778899aabbccddeeff"));
        assertEquals(Boolean.TRUE, both.get("SOS"));
        assertEquals(Boolean.TRUE, both.get("MOS"));
        assertArrayEquals(HEX.parseHex("00112233445566778899aabbccddeeff"), (byte[]) both.get("NONCE"));
    }
}
