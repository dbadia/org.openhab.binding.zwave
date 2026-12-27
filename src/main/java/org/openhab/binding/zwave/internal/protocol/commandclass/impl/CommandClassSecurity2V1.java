/**
 * Copyright (c) 2010-2018 by the respective copyright holders.
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Eclipse Public License v1.0
 * which accompanies this distribution, and is available at
 * http://www.eclipse.org/legal/epl-v10.html
 */
package org.openhab.binding.zwave.internal.protocol.commandclass.impl;

import static org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2EncapsulationExtensionType.parse;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

import org.openhab.binding.zwave.internal.protocol.SerialMessage;
import org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveCommandClass;
import org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveCommandClass.CommandClass;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveKexData;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveKeyType;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2BitmaskEnumType;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2ECDHProfile;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2EncapsulationExtensionType;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2FailType;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2KexScheme;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Class to implement the Z-Wave command class <b>COMMAND_CLASS_SECURITY_2</b> version <b>1</b>.<br>
 *
 * Command Class Security 2<br>
 *
 * This class provides static methods for processing received messages (message handler) and
 * methods to get a message to send on the Z-Wave network.<br>
 *
 * @author Dave Badia
 */
public class CommandClassSecurity2V1 {
    static final Logger logger = LoggerFactory.getLogger(CommandClassSecurity2V1.class);

    /**
     * Integer command class key for COMMAND_CLASS_SECURITY_2
     */
    public final static int COMMAND_CLASS_KEY = ZWaveCommandClass.CommandClass.COMMAND_CLASS_SECURITY_2.getKey();

    /*
     * Command names match SDS13740-1
     */
    public final static int SECURITY_2_NONCE_GET = 0x01;
    public final static int SECURITY_2_NONCE_REPORT = 0x02;
    public static final int SECURITY_2_MESSAGE_ENCAPSULATION = 0x03;
    public final static int KEX_GET = 0x04;
    public final static int KEX_REPORT = 0x05;
    public final static int KEX_SET = 0x06;
    public final static int KEX_FAIL = 0x07;
    public final static int PUBLIC_KEY_REPORT = 0x08;
    public final static int SECURITY_2_NETWORK_KEY_GET = 0x09;
    public final static int SECURITY_2_NETWORK_KEY_REPORT = 0x0A;
    public final static int SECURITY_2_NETWORK_KEY_VERIFY = 0x0B;
    public static final int SECURITY_2_TRANSFER_END = 0x0C;
    public static final int SECURITY_2_COMMANDS_SUPPORTED_GET = 0x0D;
    public static final int SECURITY_2_COMMANDS_SUPPORTED_REPORT = 0x0E;

    public static final int NONCE_LENGTH_BYTES = 16;

    private final static Map<Class<? extends Enum>, Map<Integer, ZWaveS2BitmaskEnumType>> ENUM_LOOKUP_CACHE_TABLE = new ConcurrentHashMap<>();

    public static byte[] buildKexGet(int nodeId) {
        logger.debug("NODE {}: Creating command message KEX_GET version 1", nodeId);

        ByteArrayOutputStream outputData = new ByteArrayOutputStream();
        outputData.write(COMMAND_CLASS_KEY);
        outputData.write(KEX_GET);

        return outputData.toByteArray();
    }

    public static byte[] buildKexSet(int nodeId, ZWaveKexData kexSetData) {
        ByteArrayOutputStream outputData = new ByteArrayOutputStream();
        outputData.write(COMMAND_CLASS_KEY);
        outputData.write(KEX_SET);

        // Echo[0] - CC:009F.01.06.11.00D The including node MUST set this flag to ‘0’.
        boolean echoFlag = false;
        logger.debug("NODE {}: SECURITY_2_INC >> KEX_SET echoFlag={} kexSetData={}", nodeId, echoFlag,
                kexSetData.toString());
        writeKexData(outputData, echoFlag, kexSetData);
        return outputData.toByteArray();
    }

    /**
     * KEX_SET and KEX_REPORT contain identical fields
     */
    private static void writeKexData(ByteArrayOutputStream outputData, boolean echoFlag, ZWaveKexData kexData) {
        // bitmask (1 byte)
        BitSet bitmask = new BitSet(8); // All zeros - all off

        // ECHO[0]
        if (echoFlag) {
            bitmask.set(0);
        }
        // CSA[1]
        if (kexData.isClientSideAuthentication()) {
            bitmask.set(1);
        }
        writeBitmask(bitmask, outputData);

        // Supported/Selected KEX Scheme (1 byte)
        writeBitmask(buildBitmask(kexData.getKexSchemesList()), outputData);

        // Supported/Selected ECDH Profile (1 byte)
        writeBitmask(buildBitmask(kexData.getEcdhProfileList()), outputData);

        // Granted/Requested Keys (1 byte)
        writeBitmask(buildBitmask(kexData.getKeyTypeList()), outputData);
    }

    public static byte[] buildNetworkKeyReport(int nodeId, ZWaveKeyType keyType, byte[] keybytes) throws IOException {
        logger.debug("NODE {}: Creating command message SECURITY_2_NETWORK_KEY_REPORT version 1", nodeId);

        ByteArrayOutputStream outputData = new ByteArrayOutputStream();
        outputData.write(COMMAND_CLASS_KEY);
        outputData.write(SECURITY_2_NETWORK_KEY_REPORT);

        // Granted Key (1 byte)
        ZWaveKeyType[] keysToSendArray = new ZWaveKeyType[] { keyType };
        writeBitmask(buildBitmask(keysToSendArray), outputData);

        // Network key (16 bytes)
        if (keybytes.length != 16) {
            throw new IOException("Invalid key size for network key " + keybytes.length);
        }
        outputData.write(keybytes);
        logger.debug("NODE {}: SECURITY_2_INC >> NETWORK_KEY_REPORT keyType={} keybytes.len={}", nodeId, keyType,
                keybytes.length);
        return outputData.toByteArray();
    }

    public static Map<String, Object> parseNetworkKeyGet(int nodeId, byte[] payload) {
        logger.trace("NODE {}: Parsing SECURITY_2_NETWORK_KEY_GET", nodeId);
        Map<String, Object> responseTable = new ConcurrentHashMap<String, Object>();

        // Parse 'Requested Key' (1 byte) which follows the command class and command bytes
        List<ZWaveKeyType> requestedKeysList = parseBitMask(nodeId, payload[2], ZWaveKeyType.class, ZWaveKeyType.class);
        responseTable.put("REQUESTED_KEYS", requestedKeysList);

        logger.debug("NODE {}: SECURITY_2_INC << NETWORK_KEY_GET requestedKeysList={}", nodeId, requestedKeysList);
        // Return the map of processed response data;
        return responseTable;
    }

    /**
     * The fields for KEX_SET and KEX_REPORT are the same, so we use one method to parse both
     */
    public static Map<String, Object> parseSecurity2KexReportOrKexSet(int nodeId, byte[] payload, boolean isReport) {
        String type = "";
        if (isReport) {
            logger.trace("NODE {}: Parsing SECURITY_2_KEX_REPORT", nodeId);
            type = "KEX_REPORT";
        } else {
            logger.trace("NODE {}: Parsing SECURITY_2_KEX_SET", nodeId);
            type = "KEX_SET";
        }
        Map<String, Object> responseTable = new ConcurrentHashMap<String, Object>();

        // Parse 'Echo'
        BitSet bitSet = BitSet.valueOf(new byte[] { payload[2] });
        responseTable.put("ECHO", bitSet.get(0));

        // Parse 'Request CSA'
        responseTable.put("CLIENT_SIDE_AUTHENTICATION", bitSet.get(1));

        // Parse Supported KEX Schemes
        // CC:009F.01.05.11.00B All other bits are reserved and MUST be set to zero by a sending node.
        List<ZWaveS2KexScheme> supportedKexSchemesList = parseBitMask(nodeId, payload[3], ZWaveS2KexScheme.class,
                ZWaveS2KexScheme.class);
        responseTable.put("SUPPORTED_KEX_SCHEMES", supportedKexSchemesList);

        // Parse 'Supported ECDH Profiles' (1 byte)
        List<ZWaveS2ECDHProfile> supportedECDHProfilesList = parseBitMask(nodeId, payload[4], ZWaveS2ECDHProfile.class,
                ZWaveS2ECDHProfile.class);
        responseTable.put("SUPPORTED_ECDH_PROFILES", supportedECDHProfilesList);

        // Parse 'Requested Keys' (1 byte)
        List<ZWaveKeyType> requestedKeysList = parseBitMask(nodeId, payload[5], ZWaveKeyType.class, ZWaveKeyType.class);
        responseTable.put("REQUESTED_KEYS", requestedKeysList);

        logger.debug(
                "NODE {}: SECURITY_2_INC << {} echo={} csa={}, supportedkexSchemes={} supportedEcdhProfiles={} requestedKeys={}",
                nodeId, type, responseTable.get("ECHO"), responseTable.get("CLIENT_SIDE_AUTHENTICATION"),
                supportedKexSchemesList, supportedECDHProfilesList, requestedKeysList);

        // Return the map of processed response data;
        return responseTable;
    }

    public static Map<String, Object> parsePublicKeyReport(int nodeId, byte[] payload) {
        logger.trace("NODE {}: Parsing PUBLIC_KEY_REPORT: {}", nodeId, SerialMessage.bb2hex(payload));
        Map<String, Object> responseTable = new ConcurrentHashMap<String, Object>();

        // Parse 'Including node'
        BitSet bitSet = BitSet.valueOf(new byte[] { payload[2] });
        responseTable.put("INCLUDING_NODE", bitSet.get(0));

        // ECDH Public key, follows the command class, command and flags bytes
        byte[] publicKeyBytes = Arrays.copyOfRange(payload, 3, payload.length);
        responseTable.put("NODE_PUBLIC_KEY_BYTES", publicKeyBytes);
        logger.debug("NODE {}: SECURITY_2_INC << PUBLIC_KEY_REPORT includingNode={} deviceEcdhPublicKeyBytesLength={}",
                nodeId, bitSet.get(0), publicKeyBytes.length);
        return responseTable;
    }

    public static byte[] buildPublicKeyReport(int nodeId, byte[] ourPublicKeyBytes) throws IOException {
        logger.trace("NODE {}: Creating command message PUBLIC_KEY_REPORT version 1", nodeId);

        ByteArrayOutputStream outputData = new ByteArrayOutputStream();
        outputData.write(COMMAND_CLASS_KEY);
        outputData.write(PUBLIC_KEY_REPORT);

        // bitmask (1 byte)
        BitSet bitmask = new BitSet(8); // All zeros
        bitmask.set(0); // CC:009F.01.08.11.003 When sent by the including node this flag MUST be set to ‘1’.
        writeBitmask(bitmask, outputData);

        outputData.write(ourPublicKeyBytes);
        logger.debug("NODE {}: SECURITY_2_INC >> PUBLIC_KEY_REPORT includingNode={} ourPublicKeyBytesLength={}", nodeId,
                bitmask.get(0), ourPublicKeyBytes.length);

        return outputData.toByteArray();
    }

    public static byte[] buildCommandsSupportedGet(int nodeId) {
        logger.debug("NODE {}: Creating command message SECURITY_2_COMMANDS_SUPPORTED_GET version 1", nodeId);
        return new byte[] { (byte) COMMAND_CLASS_KEY, (byte) SECURITY_2_COMMANDS_SUPPORTED_GET };
    }

    /**
     * The report lists the command classes supported with the security class used to send the report. Extended command
     * classes (0xF1-0xFF) take 2 bytes and are skipped
     *
     * @return the command class keys
     */
    public static List<Integer> parseCommandsSupportedReport(int nodeId, byte[] payload) {
        List<Integer> commandClasses = new ArrayList<>();
        for (int i = 2; i < payload.length; i++) {
            int commandClassKey = payload[i] & 0xFF;
            if (commandClassKey >= 0xF1) {
                i++;
                continue;
            }
            commandClasses.add(commandClassKey);
        }
        logger.debug("NODE {}: SECURITY_2 << COMMANDS_SUPPORTED_REPORT commandClasses={}\n{}", nodeId,
                commandClasses.stream().map(c -> String.format("0x%02X", c)).collect(Collectors.toList()),
                commandClasses.stream().map(c -> {
                    CommandClass cc = CommandClass.getCommandClass(c);
                    return String.format("0x%02X %s", c, cc == null ? "UNKNOWN" : cc.name());
                }).collect(Collectors.joining("\n")));
        return commandClasses;
    }

    public static byte[] buildNonceGet(int nodeId, int sequenceNumber) {
        logger.trace("NODE {}: Creating command message NONCE_GET version 1", nodeId);

        ByteArrayOutputStream outputData = new ByteArrayOutputStream();
        outputData.write(COMMAND_CLASS_KEY);
        outputData.write(SECURITY_2_NONCE_GET);
        // CC:009F.01.01.11.001 Sequence Number (1 byte)
        outputData.write(sequenceNumber & 0xFF);

        logger.debug("NODE {}: SECURITY_2_INC >> NONCE_GET sequenceNumber={}", nodeId, sequenceNumber & 0xFF);
        return outputData.toByteArray();
    }

    public static Map<String, Object> parseNonceGet(int nodeId, byte[] payload) {
        logger.trace("NODE {}: Parsing NONCE_GET {}", nodeId, SerialMessage.bb2hex(payload));
        Map<String, Object> responseTable = new ConcurrentHashMap<String, Object>();

        int sequenceNumber = payload[2] & 0xFF;
        responseTable.put("SEQUENCE_NUMBER", sequenceNumber);
        logger.debug("NODE {}: SECURITY_2_INC << NONCE_GET sequenceNumber={}", nodeId, sequenceNumber);
        return responseTable;
    }

    public static byte[] buildNonceReport(int nodeId, int sequenceNumber, boolean spanOutOfSync, boolean mpanOutOfSync,
            byte[] reiBytes) throws IOException {
        logger.trace("NODE {}: Creating command message SECURITY_2_COMMANDS_NONCE_REPORT version 1", nodeId);

        ByteArrayOutputStream outputData = new ByteArrayOutputStream();
        outputData.write(COMMAND_CLASS_KEY);
        outputData.write(SECURITY_2_NONCE_REPORT);

        // Sequence Number (1 byte)
        outputData.write(sequenceNumber);

        // 8 bits: MOS SOS Reserved
        BitSet bitmask = new BitSet(8); // All zeros
        if (spanOutOfSync) {
            bitmask.set(0);
        }
        if (mpanOutOfSync) {
            bitmask.set(1);
        }
        writeBitmask(bitmask, outputData);

        if (reiBytes != null && reiBytes.length != 16) {
            logger.warn("NODE {}: REI had invalid size of {}, please report this error", nodeId, reiBytes.length);
        }
        boolean reiWritten = false;
        // CC:009F.01.02.11.00F
        // If the SOS flag is set to ‘0’, the REI field MUST NOT be included in the command
        // If the SOS flag is set to ‘1’, the REI field MUST be included in the command.
        if (spanOutOfSync || mpanOutOfSync) {
            outputData.write(reiBytes);
            reiWritten = true;
        } else if (reiBytes != null) {
            logger.debug("NODE {}: buildNonceReport was passed SOS false but with an REI.  REI not sent", nodeId);
        }
        logger.debug(
                "NODE {}: SECURITY_2_INC >> NONCE_REPORT sequenceNumber={}, spanOutOfSync={}  mpanOutOfSync={} includesRei={}",
                nodeId, sequenceNumber & 0xFF, bitmask.get(0), bitmask.get(1), reiWritten);
        return outputData.toByteArray();
    }

    public static Map<String, Object> parseNonceReport(int nodeId, byte[] payload) {
        logger.trace("NODE {}: Parsing NONCE_REPORT {}", nodeId, SerialMessage.bb2hex(payload));
        Map<String, Object> responseTable = new ConcurrentHashMap<String, Object>();

        int index = 2;
        int sequenceNumber = payload[index++] & 0xFF;
        responseTable.put("SEQUENCE_NUMBER", sequenceNumber);

        byte outOfSyncMask = (byte) (payload[index++] & 0xFF);
        // Parse MOS and SOS
        responseTable.put("SOS", Boolean.valueOf((outOfSyncMask & 0x1) == 1));
        responseTable.put("MOS", Boolean.valueOf((outOfSyncMask & 0x2) != 0));

        if (payload.length >= index + NONCE_LENGTH_BYTES) {
            byte[] nonce = new byte[NONCE_LENGTH_BYTES];
            System.arraycopy(payload, index, nonce, 0, 16);
            responseTable.put("NONCE", nonce);
        }
        logger.debug(
                "NODE {}: SECURITY_2_INC << NONCE_REPORT sequenceNumber={} spanOutOfSync={} mpanOutOfSync={} includesNonce={}",
                nodeId, sequenceNumber, responseTable.get("SOS"), responseTable.get("MOS"),
                responseTable.containsKey("NONCE"));
        return responseTable;
    }

    /**
     * Step 18. A->B : KEX Report (echo) : The KEX Report Command received from Node B in step 3 is confirmed via the
     * temporary secure channel.
     */
    public static byte[] buildKexReport(int nodeId, ZWaveKexData kexReportDataFromNode) {
        logger.trace("NODE {}: Creating command message KEX_REPORT version 1", nodeId);

        ByteArrayOutputStream outputData = new ByteArrayOutputStream();
        outputData.write(COMMAND_CLASS_KEY);
        outputData.write(KEX_REPORT);

        boolean echoFlag = true;
        writeKexData(outputData, echoFlag, kexReportDataFromNode);

        logger.debug("NODE {}: SECURITY_2_INC >> KEX_REPORT echoFlag={}, kexReportData={}", nodeId, echoFlag,
                kexReportDataFromNode);
        return outputData.toByteArray();
    }

    /**
     * 3.1.7.4 Security 2 KEX Fail Command
     *
     * @param CC:009F.01.07.11.002 KEX Fail Type (1 byte) This field MUST advertise one of the types defined in Table 16
     */
    public static byte[] buildFail(int nodeId, ZWaveS2FailType failType) {
        logger.debug("NODE {}: Creating command message SECURITY_2_COMMANDS_FAIL version 1", nodeId);

        ByteArrayOutputStream outputData = new ByteArrayOutputStream();
        outputData.write(COMMAND_CLASS_KEY);
        outputData.write(KEX_FAIL);

        outputData.write(failType.toByte());
        return outputData.toByteArray();
    }

    /**
     * Step 29. A->B : Security 2 Transfer End: If Node A is able to decrypt and verify the Key Verify command, it MUST
     * respond with Security 2 Transfer End with the field “Key verified” set to ‘1’. See CC:009F.01.00.11.06B
     */
    public static byte[] buildTransferEnd(int nodeId, boolean keyVerifiedFlag) {
        logger.trace("NODE {}: Creating command message SECURITY_2_TRANSFER_END version 1", nodeId);

        ByteArrayOutputStream outputData = new ByteArrayOutputStream();
        outputData.write(COMMAND_CLASS_KEY);
        outputData.write(SECURITY_2_TRANSFER_END);

        // bitmask (1 byte)
        BitSet bitmask = new BitSet(8); // All zeros - all off

        // Leave bit [0] set to off:
        // This flag MUST be set to ‘0’ in all other cases CC:009F.01.0C.11.007

        // Key verified flag [1]
        if (keyVerifiedFlag) {
            bitmask.set(1);
        }

        // Reserved [2-7]
        // This field MUST be set to 0 by a sending node and MUST be ignored by a receiving node. CC:009F.01.0C.11.003
        writeBitmask(bitmask, outputData);

        logger.debug("NODE {}: SECURITY_2_INC >> TRANSFER_END keyVerified={}", nodeId, keyVerifiedFlag);
        return outputData.toByteArray();
    }

    public static Map<String, Object> parseTransferEnd(int nodeId, byte[] payload) {
        logger.trace("NODE {}: Parsing SECURITY_2_TRANSFER_END", nodeId);
        Map<String, Object> responseTable = new ConcurrentHashMap<String, Object>();

        // payload[0] is the command class, payload[1] is the command
        byte bitmask = (byte) (payload[2] & 0xFF);
        responseTable.put("KEY_REQUEST_COMPLETE", Boolean.valueOf((bitmask & 0x1) != 0));
        responseTable.put("KEY_VERIFIED", Boolean.valueOf((bitmask & 0x2) != 0));

        logger.debug("NODE {}: SECURITY_2_INC << TRANSFER_END keyRequestComplete={} keyVerified={}", nodeId,
                responseTable.get("KEY_REQUEST_COMPLETE"), responseTable.get("KEY_VERIFIED"));
        return responseTable;
    }

    public static Map<String, Object> handleSecurity2DecapsulationUnencyptedPortions(int nodeId, byte[] payload) {
        logger.debug("NODE {}: Parsing SECURITY_2_MESSAGE_ENCAPSULATION", nodeId);
        Map<String, Object> responseTable = new ConcurrentHashMap<String, Object>();

        // Variable length fields exist, so track the offset
        int msgOffset = 2;

        // Parse 'Sequence'
        responseTable.put("SEQUENCE", Integer.valueOf(payload[msgOffset++] & 0xFF));

        // Parse 'Extension' and 'Encrypted Extension'
        BitSet bitSet = BitSet.valueOf(new byte[] { payload[msgOffset++] });
        boolean hasPlaintextExtension = bitSet.get(0);
        responseTable.put("HAS_PLAINTEXT_EXTENSION", hasPlaintextExtension);
        boolean hasEncryptedExtension = bitSet.get(1);
        responseTable.put("HAS_ENCRYPTED_EXTENSION", hasEncryptedExtension);
        logger.debug("NODE {}: Parsing SECURITY_2_MESSAGE_ENCAPSULATION plaintextExtension={}, encryptedExtension={}",
                nodeId, hasPlaintextExtension, hasEncryptedExtension);

        // Parse the Extensions if they are present
        int extensionsStart = msgOffset;
        while (hasPlaintextExtension) {
            int extensionStart = msgOffset;
            int length = payload[msgOffset++] & 0xFF;
            byte multiByte = payload[msgOffset++];
            bitSet = BitSet.valueOf(new byte[] { multiByte });
            boolean critical = bitSet.get(6);
            hasPlaintextExtension = bitSet.get(7); // More to follow
            int typebyte = multiByte & 0x3F;
            ZWaveS2EncapsulationExtensionType type = parse(typebyte);
            logger.debug(
                    "NODE {}: Parsing SECURITY_2_MESSAGE_ENCAPSULATION extension type={} typebyte=0x{} length={} multiByte=0x{} critical={} moreToFollow={}",
                    nodeId, type, String.format("%02X", typebyte), length, String.format("%02X", multiByte & 0xFF),
                    critical, hasPlaintextExtension);
            if (type == null) {
                logger.debug(
                        "NODE {}: SECURITY_2_ERR Error parsing SECURITY_2_MESSAGE_ENCAPSULATION: could not determine extension type from typebyte=0x{}",
                        nodeId, String.format("%02X", typebyte));
                return Collections.emptyMap();
            }
            if (type.isEncrypted()) {
                logger.debug(
                        "NODE {}: Encapsulation Extension Type {} should have been encrypted, but wasn't.  Encapsulation extension ignored.",
                        nodeId, type);
            } else {
                switch (type) {
                    // 3.6.5.3.3.1 Valid Extensions and Encrypted Extensions
                    case SPAN:
                        // Parse the SPAN Extension 3.6.5.3.3.1.1
                        if (length != 18) {
                            logger.debug(
                                    "NODE {}: SECURITY_2_ERR Invalid length for SPAN extension, expected=18, found={}.  Encapsulation extension ignored.",
                                    nodeId, length);
                            // SPAN has the sender nonce, without it, we can't decrypt the payload so we stop
                            return null; // fail silently since this is not in Table 11, Security 2 bootstrapping
                        } else {
                            byte[] senderEntrophyInput = new byte[16];
                            System.arraycopy(payload, msgOffset, senderEntrophyInput, 0, 16);
                            msgOffset += 16;
                            responseTable.put("SPAN_SENDER_ENTROPHY", senderEntrophyInput);
                        }
                        break;
                    case MGRP:
                    case MOS:
                        if (critical) {
                            // CC:009F.01.03.11.008 A receiving node MUST discard the entire command if this flag is set
                            // to ‘1’ and the Type field advertises a value that the receiving node does not support
                            logger.debug(
                                    "NODE {}: SECURITY_2_ERR Encapsulation extension type={} is not supported and is marked as critical.  Dropping entire message",
                                    nodeId, type);
                            return null; // fail silently since this is not in Table 11, Security 2 bootstrapping
                        } else {
                            logger.debug("NODE {}: Encapsulation extension type={} is not supported.  Skipping", nodeId,
                                    type);
                        }
                    default:
                        if (critical) {
                            // CC:009F.01.03.11.008 A receiving node MUST discard the entire command if this flag is set
                            // to ‘1’ and the Type field advertises a value that the receiving node does not support
                            logger.debug(
                                    "NODE {}: SECURITY_2_ERR Encapsulation extension type={} is invalid and is marked as critical.  Dropping entire message",
                                    nodeId, type);
                            return null; // fail silently since this is not in Table 11, Security 2 bootstrapping
                        } else {
                            logger.warn("NODE {}: Invalid encapsulation extension type={}.  Skipping", nodeId, type);
                        }
                        break;
                }
            }
            // The Length field includes the length and type bytes
            msgOffset = extensionStart + length;
        }
        // CC:009F.01.00.11.00C the AAD includes the Length and Type fields of each extension
        responseTable.put("EXTENSION_BYTES", Arrays.copyOfRange(payload, extensionsStart, msgOffset));
        int encryptedLength = payload.length - msgOffset;
        byte[] encryptedBytes = new byte[encryptedLength];
        System.arraycopy(payload, msgOffset, encryptedBytes, 0, encryptedLength);
        responseTable.put("ENCRYPTED_BYTES", encryptedBytes);
        return responseTable;
    }

    public static void writeBitmask(BitSet bitSet, ByteArrayOutputStream outputData) {
        byte[] bytes = bitSet.toByteArray();
        byte result = 0;
        // If all bits were set to zero, we get an empty array
        if (bytes.length > 0) {
            result = bytes[0];
        }
        outputData.write(result);
    }

    /**
     * Parses a byte into a bitmask, then returns a List of the bitmask enums which were set
     *
     * @param toParse the byte to parse
     * @param enumClass The enumeration class which implements ZWaveSecurity2BitmaskEnumType
     * @param enumClassAsBitmask the same argument as enumClass, required for proper generics handling
     * @return list of the corresponding bitmask enums which were set on the given byte
     */
    private static <E extends Enum<E>, B extends ZWaveS2BitmaskEnumType> List<B> parseBitMask(int nodeId, byte toParse,
            Class<E> enumClass, Class<B> enumClassAsBitmask) {
        BitSet bitSet = BitSet.valueOf(new byte[] { toParse });
        Map<Integer, ZWaveS2BitmaskEnumType> bitMaskLookupTable = ENUM_LOOKUP_CACHE_TABLE.get(enumClass);
        if (bitMaskLookupTable == null) {
            // Not cached, build the table
            bitMaskLookupTable = new ConcurrentHashMap<>();
            for (Enum<E> enumVal : enumClass.getEnumConstants()) {
                if (enumVal instanceof ZWaveS2BitmaskEnumType) {
                    ZWaveS2BitmaskEnumType bitmaskEnumType = (ZWaveS2BitmaskEnumType) enumVal;
                    bitMaskLookupTable.put(bitmaskEnumType.getBitPosition(), bitmaskEnumType);
                } else {
                    throw new IllegalStateException(
                            "Programmatic error, " + enumVal + " does not implement ZWaveSecurity2BitmaskEnumType");
                }
            }
            ENUM_LOOKUP_CACHE_TABLE.put(enumClass, bitMaskLookupTable);
        }
        // Parse the byte into it's corresponding enum bits
        List<B> parsedList = new ArrayList<>();
        for (int i = 0; i < Byte.SIZE; i++) {
            boolean set = bitSet.get(i);
            if (set) {
                B enumValue = (B) bitMaskLookupTable.get(i);
                if (enumValue == null) {
                    logger.debug("NODE {}: Unsupported bit set on {} at position {} for byte 0x{}", nodeId,
                            enumClass.getSimpleName(), i, String.format("%02X", toParse & 0xFF));
                } else {
                    parsedList.add(enumValue);
                }
            }
        }
        return parsedList;
    }

    private static <E extends Enum<E>, B extends ZWaveS2BitmaskEnumType> BitSet buildBitmask(
            B... bitmaskValuesToInclude) {
        BitSet bitmask = new BitSet();
        for (B aValue : bitmaskValuesToInclude) {
            bitmask.set(aValue.getBitPosition());
        }
        return bitmask;
    }

    private static <E extends Enum<E>, B extends ZWaveS2BitmaskEnumType> BitSet buildBitmask(
            List<B> bitmaskValuesToInclude) {
        BitSet bitmask = new BitSet();
        for (B aValue : bitmaskValuesToInclude) {
            bitmask.set(aValue.getBitPosition());
        }
        return bitmask;
    }

    private static BitSet byteToBitSet(byte b) {
        int n = 8;
        final BitSet bitSet = new BitSet(n);
        while (n-- > 0) {
            boolean isSet = (b & 0x80) != 0;
            bitSet.set(n, isSet);
            b <<= 1;
        }
        return bitSet;
    }
}
