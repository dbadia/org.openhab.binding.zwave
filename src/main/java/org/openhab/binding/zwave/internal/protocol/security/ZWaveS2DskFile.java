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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveKeyType;
import org.openhab.core.OpenHAB;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Operator supplied DSKs used to authenticate S2 nodes during inclusion (S2 Authenticated and S2 Access Control).
 * <p>
 * Until there is a UI, the user writes the DSK of each device to be included into a text file before starting
 * inclusion. One entry per line, blank lines and lines starting with # are ignored. Each entry is either:
 * <ul>
 * <li>the full DSK: 8 groups of 5 digits, with or without dashes, e.g. 34028-23669-20938-46346-33746-07431-56634-46845
 * <li>the PIN only: the first group of 5 digits of the DSK, e.g. 34028
 * <li>the text of the device's S2/SmartStart QR code, 90 followed by at least 50 digits. Only the DSK is used
 * </ul>
 * Each group of 5 digits is the decimal value of 2 bytes of the DSK (CC:009F.01.00.11.0A7, 3.6.6.2). The DSK is the
 * first 16 bytes of the node's public key. The entry used to include a node is removed once inclusion completes.
 */
public class ZWaveS2DskFile {
    private static final Logger logger = LoggerFactory.getLogger(ZWaveS2DskFile.class);

    public static final String FILE_NAME = "zwave-s2-dsk.txt";
    private static final int DSK_LENGTH_BYTES = 16;
    private static final int PIN_LENGTH_BYTES = 2;
    private static final int NWI_HOME_ID_LENGTH_BYTES = 4;
    private static final int NWI_HOME_ID_DSK_OFFSET = 8;
    private static final int DIGITS_PER_GROUP = 5;
    private static final String QR_LEAD_IN = "90";
    private static final int QR_VERSION_OFFSET = 2;
    private static final int QR_VERSION_LENGTH = 2;
    private static final int QR_VERSION_SMART_START = 1;
    private static final int QR_CHECKSUM_OFFSET = 4;
    private static final int QR_CHECKSUMMED_DATA_OFFSET = 9;
    private static final int QR_REQUESTED_KEYS_OFFSET = 9;
    private static final int QR_REQUESTED_KEYS_LENGTH = 3;
    private static final int QR_DSK_OFFSET = 12;
    private static final int QR_DSK_DIGITS = DSK_LENGTH_BYTES / 2 * DIGITS_PER_GROUP;
    private static final Object FILE_LOCK = new Object();
    // @formatter:off
    private static final List<String> USAGE_COMMENTS = List.of(
            "# Z-Wave S2 device DSKs, used to securely include devices that request the S2 Authenticated or S2",
            "# Access Control security class (e.g. locks and garage door openers).",
            "#",
            "# Before starting inclusion, add the DSK of each device to be included, one device per line, in one",
            "# of these formats:",
            "#",
            "# 1. The full DSK (recommended): the 40 digit number printed on the device label, usually under the",
            "#    QR code. Write it as 8 groups of 5 digits, with or without dashes:",
            "#      34028-23669-20938-46346-33746-07431-56634-46845",
            "#      3402823669209384634633746074315663446845",
            "#    Several devices can be listed, the entry matching the device being included is used.",
            "#",
            "# 2. The PIN only: the first 5 digits of the DSK, often printed separately or underlined:",
            "#      34028",
            "#    Only one PIN may be listed, as a PIN can't be matched to a device. The device's full DSK is",
            "#    logged at INFO during inclusion so it can be checked against the label.",
            "#",
            "# 3. The text of the device's QR code: a long number starting with 90, as read by a QR code scanner",
            "#    app. The DSK and requested keys are taken from it (SmartStart devices are included automatically",
            "#    when powered on if the controller supports SmartStart):",
            "#      900134170003456830452308791501671993547488559311424600100409701792022000789174791233712803",
            "#",
            "# Lines starting with # are ignored. The entry used is removed from this file once inclusion",
            "# completes. If there are no entries, devices are included with S2 Unauthenticated if they support it.",
            "");
    // @formatter:on

    /**
     * A single valid entry from the file
     */
    public static class Entry {
        private final String digits;
        private final byte[] dskBytes;
        private final int qrVersion;
        private final Integer requestedKeysBitmask;

        private Entry(String digits, byte[] dskBytes, int qrVersion, Integer requestedKeysBitmask) {
            this.digits = digits;
            this.dskBytes = dskBytes;
            this.qrVersion = qrVersion;
            this.requestedKeysBitmask = requestedKeysBitmask;
        }

        public boolean isPinOnly() {
            return dskBytes.length == PIN_LENGTH_BYTES;
        }

        public boolean isQrCode() {
            return qrVersion >= 0;
        }

        public boolean isSmartStartQr() {
            return qrVersion == QR_VERSION_SMART_START;
        }

        public int getQrVersion() {
            return qrVersion;
        }

        public boolean hasRequestedKeys() {
            return requestedKeysBitmask != null;
        }

        /**
         * @return the S2/S0 key types requested in the QR code, or an empty list if this entry is not a QR code
         */
        public List<ZWaveKeyType> getRequestedKeys() {
            if (requestedKeysBitmask == null) {
                return Collections.emptyList();
            }
            List<ZWaveKeyType> keys = new ArrayList<>();
            for (ZWaveKeyType keyType : ZWaveKeyType.values()) {
                int bit = keyType.getBitPosition();
                if (bit >= 0 && (requestedKeysBitmask & (1 << bit)) != 0) {
                    keys.add(keyType);
                }
            }
            return keys;
        }

        /**
         * Computes the 4-byte SmartStart NWI Home ID from DSK bytes 9..12 (0-indexed 8..11) with the top 2 bits set
         * and the lowest bit cleared (SDS13937 / INS12350).
         *
         * @return the 4-byte NWI Home ID, or null if this is a PIN-only entry
         */
        public byte[] getNwiHomeId() {
            if (isPinOnly()) {
                return null;
            }
            byte[] homeId = new byte[NWI_HOME_ID_LENGTH_BYTES];
            homeId[0] = (byte) ((dskBytes[NWI_HOME_ID_DSK_OFFSET] & 0xFF) | 0xC0);
            homeId[1] = dskBytes[NWI_HOME_ID_DSK_OFFSET + 1];
            homeId[2] = dskBytes[NWI_HOME_ID_DSK_OFFSET + 2];
            homeId[3] = (byte) ((dskBytes[NWI_HOME_ID_DSK_OFFSET + 3] & 0xFF) & 0xFE);
            return homeId;
        }

        /**
         * @return DSK bytes 1..2, which the node obfuscates with zeros in its public key
         */
        public byte[] getPinBytes() {
            return Arrays.copyOf(dskBytes, PIN_LENGTH_BYTES);
        }

        /**
         * @return the 16 DSK bytes, or the 2 PIN bytes if this is a PIN only entry
         */
        public byte[] getDskBytes() {
            return dskBytes.clone();
        }
    }

    private final Path path;

    public ZWaveS2DskFile() {
        this(Paths.get(OpenHAB.getUserDataFolder(), "tmp", FILE_NAME));
    }

    public ZWaveS2DskFile(Path path) {
        this.path = path;
    }

    public Path getPath() {
        return path;
    }

    /**
     * Creates the file with usage comments if it doesn't exist
     */
    public void createIfMissing() {
        synchronized (FILE_LOCK) {
            if (Files.exists(path)) {
                return;
            }
            try {
                Files.createDirectories(path.getParent());
                Files.write(path, USAGE_COMMENTS, StandardCharsets.UTF_8);
                logger.info("Created S2 DSK file {}", path);
            } catch (IOException e) {
                logger.error("Error creating S2 DSK file {}: {}", path, e.getMessage());
            }
        }
    }

    /**
     * @return all valid entries in the file, or an empty list if the file doesn't exist or can't be read
     */
    public List<Entry> readEntries(int nodeId) {
        synchronized (FILE_LOCK) {
            if (!Files.exists(path)) {
                logger.debug("NODE {}: SECURITY_2_INC DSK file {} does not exist", nodeId, path);
                return Collections.emptyList();
            }
            List<String> lines;
            try {
                lines = Files.readAllLines(path, StandardCharsets.UTF_8);
            } catch (IOException e) {
                logger.error("NODE {}: SECURITY_2_INC error reading DSK file {}: {}", nodeId, path, e.getMessage());
                return Collections.emptyList();
            }
            List<Entry> entries = new ArrayList<>();
            for (int i = 0; i < lines.size(); i++) {
                String line = lines.get(i).strip();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                Entry entry = parseEntry(line);
                if (entry == null) {
                    logger.warn("NODE {}: SECURITY_2_INC ignoring invalid entry on line {} of {}", nodeId, i + 1, path);
                } else {
                    entries.add(entry);
                }
            }
            return entries;
        }
    }

    /**
     * @param line a full DSK (40 digits), PIN (5 digits) or QR code text, dashes and whitespace are ignored
     * @return the parsed entry, or null if the line is not a valid DSK, PIN or QR code
     */
    public static Entry parseEntry(String line) {
        String digits = line.replaceAll("[\\s-]", "");
        if (!digits.matches("[0-9]+")) {
            return null;
        }
        String dskDigits = digits;
        int qrVersion = -1;
        Integer requestedKeysBitmask = null;
        if (digits.startsWith(QR_LEAD_IN) && digits.length() >= QR_DSK_OFFSET + QR_DSK_DIGITS) {
            if (!isQrChecksumValid(digits)) {
                return null;
            }
            qrVersion = Integer.parseInt(digits.substring(QR_VERSION_OFFSET, QR_VERSION_OFFSET + QR_VERSION_LENGTH));
            int keysMask = Integer.parseInt(
                    digits.substring(QR_REQUESTED_KEYS_OFFSET, QR_REQUESTED_KEYS_OFFSET + QR_REQUESTED_KEYS_LENGTH));
            if (keysMask > 0xFF) {
                return null;
            }
            requestedKeysBitmask = keysMask;
            dskDigits = digits.substring(QR_DSK_OFFSET, QR_DSK_OFFSET + QR_DSK_DIGITS);
        }
        byte[] bytes = parseGroups(dskDigits);
        return bytes == null ? null : new Entry(digits, bytes, qrVersion, requestedKeysBitmask);
    }

    /**
     * The QR code checksum is the first 2 bytes of the SHA-1 hash of the text following the checksum, as 5 digits
     * (Node Provisioning QR Code Format, SDS13937)
     */
    private static boolean isQrChecksumValid(String qrDigits) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-1")
                    .digest(qrDigits.substring(QR_CHECKSUMMED_DATA_OFFSET).getBytes(StandardCharsets.US_ASCII));
            int checksum = ((hash[0] & 0xFF) << 8) | (hash[1] & 0xFF);
            return Integer.parseInt(qrDigits.substring(QR_CHECKSUM_OFFSET, QR_CHECKSUMMED_DATA_OFFSET)) == checksum;
        } catch (NoSuchAlgorithmException e) {
            logger.error("SECURITY_2_INC SHA-1 not available to check QR code: {}", e.getMessage());
            return false;
        }
    }

    /**
     * @return the bytes of a DSK (8 groups) or PIN (1 group) of 5 digits, or null if invalid
     */
    private static byte[] parseGroups(String digits) {
        int numberOfGroups = digits.length() / DIGITS_PER_GROUP;
        if (digits.length() % DIGITS_PER_GROUP != 0
                || (numberOfGroups * 2 != DSK_LENGTH_BYTES && numberOfGroups * 2 != PIN_LENGTH_BYTES)) {
            return null;
        }
        byte[] bytes = new byte[numberOfGroups * 2];
        for (int group = 0; group < numberOfGroups; group++) {
            int value = Integer.parseInt(digits.substring(group * DIGITS_PER_GROUP, (group + 1) * DIGITS_PER_GROUP));
            if (value > 0xFFFF) {
                return null;
            }
            bytes[group * 2] = (byte) (value >> 8);
            bytes[group * 2 + 1] = (byte) value;
        }
        return bytes;
    }

    /**
     * Finds the entry to use for a node. A full DSK entry is used if its bytes 3..16 match the node's public key.
     * Otherwise, a PIN only entry is used if it's the only PIN only entry in the file, as a PIN can't be matched to a
     * node.
     *
     * @param entries the entries from {@link #readEntries(int)}
     * @param nodePublicKey the node's public key, with DSK bytes 1..2 obfuscated by zeros
     * @return the matching entry or null if there isn't one
     */
    public static Entry findMatch(List<Entry> entries, byte[] nodePublicKey) {
        for (Entry entry : entries) {
            if (!entry.isPinOnly() && Arrays.equals(entry.dskBytes, PIN_LENGTH_BYTES, DSK_LENGTH_BYTES, nodePublicKey,
                    PIN_LENGTH_BYTES, DSK_LENGTH_BYTES)) {
                return entry;
            }
        }
        List<Entry> pinEntries = entries.stream().filter(Entry::isPinOnly).collect(Collectors.toList());
        return pinEntries.size() == 1 ? pinEntries.get(0) : null;
    }

    /**
     * Finds a full-DSK entry whose derived SmartStart NWI Home ID matches the given 4-byte Home ID.
     *
     * @param entries the entries from {@link #readEntries(int)}
     * @param nwiHomeId the 4-byte NWI Home ID received in a SmartStart Prime frame
     * @return the matching entry, or null if none matches
     */
    public static Entry findMatchByHomeId(List<Entry> entries, byte[] nwiHomeId) {
        if (nwiHomeId == null || nwiHomeId.length != NWI_HOME_ID_LENGTH_BYTES) {
            return null;
        }
        for (Entry entry : entries) {
            if (entry.isPinOnly() == false && Arrays.equals(entry.getNwiHomeId(), nwiHomeId)) {
                return entry;
            }
        }
        return null;
    }

    /**
     * Formats a 4-byte NWI Home ID as uppercase hex for logging.
     */
    public static String formatHomeId(byte[] nwiHomeId) {
        if (nwiHomeId == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder(nwiHomeId.length * 2);
        for (byte b : nwiHomeId) {
            sb.append(String.format("%02X", b & 0xFF));
        }
        return sb.toString();
    }

    /**
     * Removes the first line in the file which holds the given entry. Comments and other entries are kept.
     */
    public void remove(Entry entry, int nodeId) {
        synchronized (FILE_LOCK) {
            try {
                if (!Files.exists(path)) {
                    return;
                }
                List<String> lines = new ArrayList<>(Files.readAllLines(path, StandardCharsets.UTF_8));
                for (int i = 0; i < lines.size(); i++) {
                    String line = lines.get(i).strip();
                    if (line.isEmpty() || line.startsWith("#")) {
                        continue;
                    }
                    Entry lineEntry = parseEntry(line);
                    if (lineEntry != null && lineEntry.digits.equals(entry.digits)) {
                        lines.remove(i);
                        Path tempPath = path.resolveSibling(path.getFileName() + ".tmp");
                        Files.write(tempPath, lines, StandardCharsets.UTF_8);
                        Files.move(tempPath, path, StandardCopyOption.REPLACE_EXISTING);
                        logger.info("NODE {}: SECURITY_2_INC removed the DSK entry on line {} of {}", nodeId, i + 1,
                                path);
                        return;
                    }
                }
                logger.warn("NODE {}: SECURITY_2_INC DSK entry used for inclusion was no longer in {}", nodeId, path);
            } catch (IOException e) {
                logger.error("NODE {}: SECURITY_2_INC error removing DSK entry from {}: {}", nodeId, path,
                        e.getMessage());
            }
        }
    }

    /**
     * Formats the DSK in the node's public key as it is printed on the device label. The first group is shown as xxxxx
     * when it's obfuscated
     */
    public static String formatDsk(byte[] nodePublicKey, boolean obfuscated) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < DSK_LENGTH_BYTES; i += 2) {
            if (i > 0) {
                sb.append('-');
            }
            if (i == 0 && obfuscated) {
                sb.append("xxxxx");
            } else {
                sb.append(String.format("%05d", ((nodePublicKey[i] & 0xFF) << 8) | (nodePublicKey[i + 1] & 0xFF)));
            }
        }
        return sb.toString();
    }
}
