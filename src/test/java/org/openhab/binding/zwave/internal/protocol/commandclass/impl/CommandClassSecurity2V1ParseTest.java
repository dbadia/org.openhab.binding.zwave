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

import java.io.IOException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveKexData;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveKeyType;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2ECDHProfile;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2KexScheme;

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

    /**
     * A node requesting S2 Access Control and S0 (bit 7). The KEX_REPORT echo must be identical, otherwise the node
     * aborts with KEX_FAIL_AUTH
     */
    @SuppressWarnings("unchecked")
    @Test
    public void testKexReportWithS0EchoesAllRequestedKeys() {
        Map<String, Object> response = CommandClassSecurity2V1.parseSecurity2KexReportOrKexSet(29,
                HEX.parseHex("9f0500020184"), true);
        List<ZWaveKeyType> requestedKeys = (List<ZWaveKeyType>) response.get("REQUESTED_KEYS");
        assertEquals(List.of(ZWaveKeyType.S2_ACCESS_CONTROL, ZWaveKeyType.S0), requestedKeys);

        ZWaveKexData kexReport = new ZWaveKexData(false, (List<ZWaveS2KexScheme>) response.get("SUPPORTED_KEX_SCHEMES"),
                (List<ZWaveS2ECDHProfile>) response.get("SUPPORTED_ECDH_PROFILES"), requestedKeys);
        assertArrayEquals(HEX.parseHex("9f0501020184"), CommandClassSecurity2V1.buildKexReport(29, kexReport));
    }

    @Test
    public void testBuildNetworkKeyReportRejectsInvalidKeyLength() {
        assertThrows(IOException.class,
                () -> CommandClassSecurity2V1.buildNetworkKeyReport(2, ZWaveKeyType.S2_AUTHENTICATED, new byte[15]));
    }
}
