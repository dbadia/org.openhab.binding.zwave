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
package org.openhab.binding.zwave.internal.protocol.security;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveKeyType;

public class ZWaveS2DskFileTest {
    private static final HexFormat HEX = HexFormat.of();
    private static final String DSK = "34028-23669-20938-46346-33746-07431-56634-46845";
    private static final String OTHER_DSK = "11111-22222-33333-44444-55555-00001-00002-00003";
    private static final byte[] DSK_BYTES = HEX.parseHex("84ec5c7551cab50a83d21d07dd3ab6fd");

    @TempDir
    Path tempDir;

    /**
     * The node's public key as received in PUBLIC_KEY_REPORT: DSK followed by the rest of the key, with DSK bytes 1..2
     * obfuscated
     */
    private static byte[] obfuscatedPublicKey(byte[] dsk) {
        byte[] key = Arrays.copyOf(dsk, 32);
        Arrays.fill(key, 16, 32, (byte) 0x5A);
        key[0] = 0;
        key[1] = 0;
        return key;
    }

    private Path writeFile(String... lines) throws Exception {
        Path path = tempDir.resolve(ZWaveS2DskFile.FILE_NAME);
        Files.write(path, List.of(lines), StandardCharsets.UTF_8);
        return path;
    }

    @Test
    public void testParseFullDskWithAndWithoutDashes() {
        ZWaveS2DskFile.Entry withDashes = ZWaveS2DskFile.parseEntry(DSK);
        ZWaveS2DskFile.Entry withoutDashes = ZWaveS2DskFile.parseEntry(DSK.replace("-", ""));
        ZWaveS2DskFile.Entry withSpaces = ZWaveS2DskFile.parseEntry(" " + DSK.replace("-", " ") + " ");
        for (ZWaveS2DskFile.Entry entry : List.of(withDashes, withoutDashes, withSpaces)) {
            assertNotNull(entry);
            assertFalse(entry.isPinOnly());
            assertArrayEquals(DSK_BYTES, entry.getDskBytes());
            assertArrayEquals(HEX.parseHex("84ec"), entry.getPinBytes());
        }
    }

    @Test
    public void testParsePin() {
        ZWaveS2DskFile.Entry entry = ZWaveS2DskFile.parseEntry("45683");
        assertNotNull(entry);
        assertTrue(entry.isPinOnly());
        assertArrayEquals(HEX.parseHex("b273"), entry.getPinBytes());
    }

    @Test
    public void testParseInvalid() {
        assertNull(ZWaveS2DskFile.parseEntry("4568"));
        assertNull(ZWaveS2DskFile.parseEntry("456830"));
        assertNull(ZWaveS2DskFile.parseEntry("65536"));
        assertNull(ZWaveS2DskFile.parseEntry("4568a"));
        assertNull(ZWaveS2DskFile.parseEntry(DSK.substring(6)));
        assertNull(ZWaveS2DskFile.parseEntry(DSK + "-12345"));
    }

    @Test
    public void testReadEntriesSkipsCommentsAndInvalidLines() throws Exception {
        Path path = writeFile("# comment", "", DSK, "not a dsk", "45683");
        List<ZWaveS2DskFile.Entry> entries = new ZWaveS2DskFile(path).readEntries(2);
        assertEquals(2, entries.size());
        assertFalse(entries.get(0).isPinOnly());
        assertTrue(entries.get(1).isPinOnly());
    }

    @Test
    public void testReadEntriesMissingFile() {
        assertTrue(new ZWaveS2DskFile(tempDir.resolve("missing.txt")).readEntries(2).isEmpty());
    }

    @Test
    public void testFindMatchFullDsk() {
        List<ZWaveS2DskFile.Entry> entries = List.of(ZWaveS2DskFile.parseEntry(OTHER_DSK),
                ZWaveS2DskFile.parseEntry(DSK.replace("-", "")), ZWaveS2DskFile.parseEntry("45683"));
        assertSame(entries.get(1), ZWaveS2DskFile.findMatch(entries, obfuscatedPublicKey(DSK_BYTES)));
    }

    @Test
    public void testFindMatchSinglePin() {
        List<ZWaveS2DskFile.Entry> entries = List.of(ZWaveS2DskFile.parseEntry(OTHER_DSK),
                ZWaveS2DskFile.parseEntry("34028"));
        assertSame(entries.get(1), ZWaveS2DskFile.findMatch(entries, obfuscatedPublicKey(DSK_BYTES)));
    }

    @Test
    public void testFindMatchNone() {
        byte[] key = obfuscatedPublicKey(DSK_BYTES);
        assertNull(ZWaveS2DskFile.findMatch(List.of(ZWaveS2DskFile.parseEntry(OTHER_DSK)), key));
        assertNull(ZWaveS2DskFile
                .findMatch(List.of(ZWaveS2DskFile.parseEntry("34028"), ZWaveS2DskFile.parseEntry("45683")), key));
        assertNull(ZWaveS2DskFile.findMatch(List.of(), key));
    }

    private static final String QR = "900134170003456830452308791501671993547488559311424600100409701792022000789174791233712803";
    private static final String QR_DSK = "45683-04523-08791-50167-19935-47488-55931-14246";

    @Test
    public void testParseQrCode() {
        ZWaveS2DskFile.Entry entry = ZWaveS2DskFile.parseEntry(QR);
        assertNotNull(entry);
        assertFalse(entry.isPinOnly());
        assertArrayEquals(ZWaveS2DskFile.parseEntry(QR_DSK).getDskBytes(), entry.getDskBytes());
        assertArrayEquals(HEX.parseHex("b273"), entry.getPinBytes());

        // QR code without the optional TLV blocks
        assertArrayEquals(entry.getDskBytes(),
                ZWaveS2DskFile.parseEntry("9001" + "06725" + QR.substring(9, 52)).getDskBytes());
        // wrong checksum
        assertNull(ZWaveS2DskFile.parseEntry(QR.replace("9001341700", "9001341710")));
        // corrupted data
        assertNull(ZWaveS2DskFile.parseEntry(QR.substring(0, QR.length() - 1) + "4"));
    }

    @Test
    public void testRemoveQrCode() throws Exception {
        Path path = writeFile(OTHER_DSK, QR);
        ZWaveS2DskFile file = new ZWaveS2DskFile(path);
        List<ZWaveS2DskFile.Entry> entries = file.readEntries(2);
        byte[] key = obfuscatedPublicKey(ZWaveS2DskFile.parseEntry(QR_DSK).getDskBytes());
        ZWaveS2DskFile.Entry match = ZWaveS2DskFile.findMatch(entries, key);
        assertNotNull(match);
        file.remove(match, 2);
        assertEquals(List.of(OTHER_DSK), Files.readAllLines(path));
    }

    @Test
    public void testRemoveKeepsOtherLines() throws Exception {
        Path path = writeFile("# my devices", OTHER_DSK, DSK.replace("-", ""), "45683");
        ZWaveS2DskFile file = new ZWaveS2DskFile(path);
        file.remove(ZWaveS2DskFile.parseEntry(DSK), 2);
        assertEquals(List.of("# my devices", OTHER_DSK, "45683"), Files.readAllLines(path));
        file.remove(ZWaveS2DskFile.parseEntry("45683"), 2);
        assertEquals(List.of("# my devices", OTHER_DSK), Files.readAllLines(path));
    }

    @Test
    public void testCreateIfMissing() throws Exception {
        Path path = tempDir.resolve("tmp").resolve(ZWaveS2DskFile.FILE_NAME);
        ZWaveS2DskFile file = new ZWaveS2DskFile(path);
        file.createIfMissing();
        assertTrue(Files.exists(path));
        assertTrue(Files.readAllLines(path).stream().allMatch(l -> l.isEmpty() || l.startsWith("#")));
        assertTrue(file.readEntries(2).isEmpty());

        Files.write(path, List.of(DSK), StandardCharsets.UTF_8);
        file.createIfMissing();
        assertEquals(List.of(DSK), Files.readAllLines(path));
    }

    @Test
    public void testFormatDsk() {
        byte[] key = obfuscatedPublicKey(DSK_BYTES);
        assertEquals("xxxxx-23669-20938-46346-33746-07431-56634-46845", ZWaveS2DskFile.formatDsk(key, true));
        key[0] = (byte) 0x84;
        key[1] = (byte) 0xEC;
        assertEquals(DSK, ZWaveS2DskFile.formatDsk(key, false));
    }

    @Test
    public void testParseQrRequestedKeysAndVersion() {
        ZWaveS2DskFile.Entry qrEntry = ZWaveS2DskFile.parseEntry(QR);
        assertNotNull(qrEntry);
        assertTrue(qrEntry.isQrCode());
        assertTrue(qrEntry.isSmartStartQr());
        assertEquals(1, qrEntry.getQrVersion());
        assertTrue(qrEntry.hasRequestedKeys());
        List<ZWaveKeyType> keys = qrEntry.getRequestedKeys();
        assertEquals(2, keys.size());
        assertTrue(keys.contains(ZWaveKeyType.S2_UNAUTHENTICATED));
        assertTrue(keys.contains(ZWaveKeyType.S2_AUTHENTICATED));

        ZWaveS2DskFile.Entry dskEntry = ZWaveS2DskFile.parseEntry(DSK);
        assertNotNull(dskEntry);
        assertFalse(dskEntry.isQrCode());
        assertFalse(dskEntry.isSmartStartQr());
        assertFalse(dskEntry.hasRequestedKeys());
        assertTrue(dskEntry.getRequestedKeys().isEmpty());
    }

    @Test
    public void testNwiHomeIdDerivationAndMatching() {
        // DSK_BYTES = 84ec5c7551cab50a 83d21d07 dd3ab6fd -> bytes 9..12 (0-indexed 8..11) = 83 d2 1d 07
        // Top 2 bits set on byte 0: 0x83 | 0xC0 = 0xC3; lowest bit cleared on byte 3: 0x07 & 0xFE = 0x06
        ZWaveS2DskFile.Entry dskEntry = ZWaveS2DskFile.parseEntry(DSK);
        byte[] expectedHomeId = HEX.parseHex("c3d21d06");
        assertArrayEquals(expectedHomeId, dskEntry.getNwiHomeId());
        assertEquals("C3D21D06", ZWaveS2DskFile.formatHomeId(expectedHomeId));

        // QR_DSK = 45683-04523-08791-50167-19935-47488-55931-14246
        // Group 5 = 19935 (0x4DDF), Group 6 = 47488 (0xB980) -> bytes 8..11 = 4d df b9 80
        // Top 2 bits set: 0x4D | 0xC0 = 0xCD; lowest bit cleared: 0x80 & 0xFE = 0x80 -> cd df b9 80
        ZWaveS2DskFile.Entry qrEntry = ZWaveS2DskFile.parseEntry(QR);
        byte[] expectedQrHomeId = HEX.parseHex("cddfb980");
        assertArrayEquals(expectedQrHomeId, qrEntry.getNwiHomeId());

        ZWaveS2DskFile.Entry pinEntry = ZWaveS2DskFile.parseEntry("45683");
        assertNull(pinEntry.getNwiHomeId());

        List<ZWaveS2DskFile.Entry> entries = List.of(pinEntry, dskEntry, qrEntry);
        assertSame(dskEntry, ZWaveS2DskFile.findMatchByHomeId(entries, expectedHomeId));
        assertSame(qrEntry, ZWaveS2DskFile.findMatchByHomeId(entries, expectedQrHomeId));
        assertNull(ZWaveS2DskFile.findMatchByHomeId(entries, HEX.parseHex("c0000000")));
        assertNull(ZWaveS2DskFile.findMatchByHomeId(entries, new byte[] { 1, 2, 3 }));
        assertNull(ZWaveS2DskFile.findMatchByHomeId(entries, null));
    }
}
