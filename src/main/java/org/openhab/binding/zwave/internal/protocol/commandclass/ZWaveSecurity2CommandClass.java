/**
 * Copyright (c) 2010-2018 by the respective copyright holders.
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Eclipse Public License v1.0
 * which accompanies this distribution, and is available at
 * http://www.eclipse.org/legal/epl-v10.html
 */
package org.openhab.binding.zwave.internal.protocol.commandclass;

import static org.openhab.binding.zwave.internal.protocol.commandclass.impl.CommandClassSecurity2V1.*;
import static org.openhab.binding.zwave.internal.protocol.security.crypto.ZWaveCryptoOperationsFactory.getCryptoProvider;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Queue;
import java.util.Random;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;

import javax.crypto.SecretKey;

import org.apache.commons.lang3.ArrayUtils;
import org.openhab.binding.zwave.internal.protocol.SerialMessage;
import org.openhab.binding.zwave.internal.protocol.ZWaveCommandClassPayload;
import org.openhab.binding.zwave.internal.protocol.ZWaveController;
import org.openhab.binding.zwave.internal.protocol.ZWaveEndpoint;
import org.openhab.binding.zwave.internal.protocol.ZWaveMessagePayloadTransaction;
import org.openhab.binding.zwave.internal.protocol.ZWaveNode;
import org.openhab.binding.zwave.internal.protocol.ZWaveTransaction.TransactionPriority;
import org.openhab.binding.zwave.internal.protocol.commandclass.impl.CommandClassSecurity2V1;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveKexData;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveProtocolViolationException;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveSecurityNetworkKeys;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveSpanStorage;
import org.openhab.binding.zwave.internal.protocol.security.crypto.ZWaveCryptoException;
import org.openhab.binding.zwave.internal.protocol.security.crypto.ZWaveCryptoOperations;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveKeyType;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2ECDHProfile;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2EncapsulationExtensionType;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2FailType;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2KexScheme;
import org.openhab.binding.zwave.internal.protocol.transaction.ZWaveCommandClassTransactionPayload;
import org.openhab.binding.zwave.internal.protocol.transaction.ZWaveCommandClassTransactionPayloadBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.common.annotations.VisibleForTesting;
import com.google.common.collect.EvictingQueue;
import com.thoughtworks.xstream.annotations.XStreamAlias;
import com.thoughtworks.xstream.annotations.XStreamOmitField;

/**
 * ZWave security 2 command class v1
 *
 * <p/>
 * <b>Implemenation Notes: (still spec compliant)</b>
 * <li>A. The spec allows for devices to be issued more than one of ZWaveSecurity2KeyType. But, we only issue one of
 * ZWaveSecurity2KeyType to each node because:
 * A1) The encapsulation frame has no indicator of which key is in use so we don't know which key the device used (or
 * the
 * controller should use) during encapsulation/decapsulation. We could use trial and error but that is highly
 * inefficient
 *
 * <li>B. The S0 security class (Table 13) is not implemented because nodes can just use COMMAND_CLASS_SECURITY instead
 * of this class.
 * The spec is ambiguous about the S0 security class in the the following ways:
 * B1) Why a class wanting S0 would send the Security2 command instead of the original Security command (which already
 * supports S0)?
 * B2) How the keys are exchanged? The flows in details in 3.5 look identical to that of COMMAND_CLASS_SECURITY but
 * CC:009F.01.00.11.037 shows use of ECDH Temporary Key
 * </li>
 * <p/>
 * <li></li>
 *
 * <p/>
 * <b>Spec compliance issues/ambiguities:</b>
 * <li>Is the inclusion controller a "supporting always listening node"? If yes, we must store at least 5 SPAN entries
 * for each node CC:009F.01.00.11.0A0</li>
 * <li>CC:009F.01.00.11.017.11.0A0 requires we use a hardware source of entropy to see our RNG. While some chipsets do
 * support this, we have no way of knowing if we are running on such hardware.</li>
 *
 * @author Dave Badia
 */
@XStreamAlias("COMMAND_CLASS_SECURITY_2")
public class ZWaveSecurity2CommandClass extends ZWaveCommandClass implements ZWaveSecurityCommandClass {
    private enum PreAgreedNonceType {
        SPAN,
        MPAN
    };

    private static final int ENTROPHY_INPUT_SIZE = 16;
    // CC:009F.01.00.11.006 The Nonce length MUST be 13 bytes
    private static final int SPAN_NONCE_SIZE = 13;

    private static final Random INSECURE_RANDOM = new Random();

    private static final Logger logger = LoggerFactory.getLogger(ZWaveSecurity2CommandClass.class);

    private static final long _10_SECONDS_MILLIS = TimeUnit.SECONDS.toMillis(10);

    private static final long _20_SECONDS_MILLIS = TimeUnit.SECONDS.toMillis(20);

    private static final ExecutorService BACKGROUND_EXECUTOR_SERVICE = Executors.newCachedThreadPool();

    /**
     * S2 requires all messages be encrypted, so it's easier to create an exemption list
     */
    // @formatter:off
    private static final List<Integer> SECURITY_EXEMPT_COMMANDS = Arrays.asList(
            SECURITY_2_NONCE_GET,
            SECURITY_2_NONCE_REPORT,
            // Secure inclusion commands:
            KEX_GET,
            KEX_REPORT,
            KEX_SET,
            PUBLIC_KEY_REPORT,
            KEX_FAIL,
            // Is the security encapsulation itself
            SECURITY_2_MESSAGE_ENCAPSULATION
    );
    // @formatter:on

    @XStreamOmitField
    private Object kexDataLock = new Object();

    @XStreamOmitField
    private ZWaveKexData kexSetDataSentToNode = null;

    @XStreamOmitField
    // We also use this object for wait/notify
    private AtomicBoolean ourTempEcdhKeyPairGenerationInProgress = new AtomicBoolean(false);

    @XStreamOmitField
    private volatile KeyPair ourTempEcdhKeyPair;

    /**
     * The temporary AES key used during inclusion. Must be set to null once permanent keys are in use
     */
    @VisibleForTesting
    @XStreamOmitField
    SecretKey tempAesCcmKey;
    /**
     * The temporary Personalization String used during inclusion. Must be set to null once permanent keys are in use
     */
    @VisibleForTesting
    @XStreamOmitField
    byte[] tempPersonalizationString;

    @XStreamOmitField
    private ZWaveKexData kexReportDataFromNode;

    /**
     * The KEX_REPORT received from the node in step 3, kept until inclusion completes so it can be echoed in step 18.
     * Unlike {@link #kexReportDataFromNode}, this is not cleared by {@link #waitForKexReportFromNode}
     */
    @XStreamOmitField
    private ZWaveKexData kexReportReceivedFromNode;

    @XStreamOmitField
    private byte[] deviceEcdhPublicKeyBytes;

    @XStreamOmitField
    private List<ZWaveKeyType> keysThatNeedToBeSent;

    /**
     * CC:009F.01.00.11.02D A receiving node MUST use the Sequence Number field in the Nonce Get, Nonce Report and
     * Message Encapsulation commands for duplicate detection.
     *
     * The spec requires this counter be incremented each time the node sends us a message. But the field is only a
     * byte and starts with a random value on each node restart. Therefore, instead of keeping a single value and having
     * to deal with rollover logic, we keep a fixed length queue and just see if a new value exists in the queue or not
     *
     * @XStreamOmitField as we have no idea how long the controller node has been offline and how many messages the
     *                   node while the controller was offline
     */
    @XStreamOmitField
    private Queue<Integer> duplicateSequenceCounterQueue = EvictingQueue.create(5);

    // @formatter:off
    /**
     * There is no AtomicByte class, so we use AtomicInteger and cast to byte as needed.
     *
     * This is as suggested in the API docs for the java.util.concurrent package:
     *      Additionally, classes are provided only for those types that are commonly useful in intended applications.
     *      For example, there is no atomic class for representing byte. In those infrequent cases where you would like to do
     *      so, you can use an AtomicInteger to hold byte values, and cast appropriately
     */
    // @formatter:on
    private AtomicInteger outgoingSequenceCounter = null;

    /**
     * CC:009F.01.00.11.01B Singlecast
     * The Receiver uses its PRNG to generate a random 16-byte Nonce, store it in the SPAN table and send it in a Nonce
     * Report to the Sender, with the Singlecast Out of Sync (SOS) flag set, to indicate that the frame contains a
     * Receiver’s Entropy Input (REI).
     * a. The Sender stores the Receiver’s Entropy Input in the SPAN table in the entry matching the the receiver’s
     * NodeID.
     */
    @VisibleForTesting
    @XStreamOmitField
    byte[] lastREISentToNode = null;

    /**
     * Store a copy of the last message we encapsulated in case the node can't decrypt and we need to resend.
     * See CC:009F.01.00.11.01D
     */
    private byte[] lastMessageEncapsulated = null;

    /**
     * Set when we sent a NONCE_GET so the NONCE_REPORT which follows is used to establish a SPAN
     */
    @XStreamOmitField
    private volatile boolean nonceGetOutstanding = false;

    /**
     * The sender entropy input of a SPAN established from a solicited NONCE_REPORT. It MUST be sent to the node in a
     * SPAN extension with the next encapsulated message
     */
    @XStreamOmitField
    private byte[] pendingSpanSenderEntropyInput = null;

    @XStreamOmitField
    private Object responseQueuedLock = new Object();

    /**
     * The time each CommandClassSecurity2V1 command was last queued for transmission to the node, guarded by
     * {@link #responseQueuedLock}
     */
    @XStreamOmitField
    private Map<Integer, Long> responseQueuedAt = new HashMap<>();

    /**
     * Flag that is periodically checked by ZWaveNodeInitStageAdvancer to see if secure pairing should continue
     */
    @XStreamOmitField
    @VisibleForTesting
    AtomicBoolean continueSecureInclusion = new AtomicBoolean(true);

    /**
     * Used in conjunction with {@link #continueSecureInclusion}. If continueSecurePairing == true,
     * ZWaveNodeInitStageAdvancer must check this field to see if a FAIL command should be sent to the node
     */
    @XStreamOmitField
    private volatile ZWaveProtocolViolationException protocolViolationException = null;

    /**
     * At the moment, the spec defines only 1 valid profile, so it is safe to hardcode it
     */
    @XStreamOmitField
    private ZWaveS2ECDHProfile ecdhProfileInUse = ZWaveS2ECDHProfile.Curve25519;

    @XStreamOmitField
    private ZWaveSecurityNetworkKeys securityNetworkKeys;

    /**
     * Track which keys have been granted to this node, sorted from strongest to weakest
     */
    private List<ZWaveKeyType> grantedKeysList;

    /**
     * Flag set by ZWaveNodeInitStageAdvancer if secure inclusion is in progress
     */
    @XStreamOmitField
    private AtomicBoolean performingSecureInclusion = new AtomicBoolean(false);

    /**
     * The encapsulation command has no key indicator, so we track the key being exchange so we know where to store the
     * new SPAN
     */
    @VisibleForTesting
    @XStreamOmitField
    ZWaveKeyType pairingKeyInUse = ZWaveKeyType.S2_TEMP;

    /**
     * The SPAN shared by inbound and outbound messages for this node
     * XStreamOmitField since, when the controller was offline, many SPANs may have been used
     */
    @VisibleForTesting
    @XStreamOmitField
    ZWaveSpanStorage spanStorage = new ZWaveSpanStorage();

    /**
     * CC:009F.01.00.11.01D a decryption failure resyncs the SPAN by sending a Nonce Report with SOS. This limits the
     * number of consecutive resyncs so we don't loop forever with a node whose messages we can never decrypt
     */
    private static final int MAX_CONSECUTIVE_DECRYPTION_RESYNCS = 3;

    @VisibleForTesting
    @XStreamOmitField
    int decryptionResyncsSinceLastSuccess = 0;

    @XStreamOmitField
    private Object transferEndLock = new Object();

    /**
     * Used for co-ordination of if/when the TRANSFER_END command was received, guarded by {@link #transferEndLock}
     */
    @XStreamOmitField
    private long timestampOfReceivedTransferEnd = 0;

    /**
     * Creates a new instance of the ZWaveSecurity2CommandClass class.
     *
     * @param node
     *            the node this command class belongs to
     *            the controller to use
     * @param controller
     * @param endpoint
     *            the endpoint this Command class belongs to
     */
    public ZWaveSecurity2CommandClass(ZWaveNode node, ZWaveController controller, ZWaveEndpoint endpoint) {
        super(node, controller, endpoint);
    }

    /**
     * XStream doesn't call the constructor, so recreate the transient state when the node is restored from file
     */
    private Object readResolve() {
        kexDataLock = new Object();
        ourTempEcdhKeyPairGenerationInProgress = new AtomicBoolean(false);
        duplicateSequenceCounterQueue = EvictingQueue.create(5);
        responseQueuedLock = new Object();
        responseQueuedAt = new HashMap<>();
        continueSecureInclusion = new AtomicBoolean(true);
        ecdhProfileInUse = ZWaveS2ECDHProfile.Curve25519;
        performingSecureInclusion = new AtomicBoolean(false);
        pairingKeyInUse = ZWaveKeyType.S2_TEMP;
        spanStorage = new ZWaveSpanStorage();
        transferEndLock = new Object();
        return this;
    }

    /**
     * @return true once S2 bootstrapping has completed and keys were granted to the node
     */
    public boolean isSecurelyIncluded() {
        return grantedKeysList != null && !grantedKeysList.isEmpty() && !performingSecureInclusion.get();
    }

    private int getControllerNodeId() {
        return getController().getOwnNodeId();
    }

    private byte[] getHomeIdBytes() {
        return ByteBuffer.allocate(4).putInt(getController().getHomeId()).array();
    }

    @Override
    public CommandClass getCommandClass() {
        return CommandClass.COMMAND_CLASS_SECURITY_2;
    }

    @ZWaveResponseHandler(id = CommandClassSecurity2V1.SECURITY_2_NONCE_GET, name = "SECURITY_2_NONCE_GET")
    public void handleNonceGet(ZWaveCommandClassPayload payload, int endpoint) {
        if (performingSecureInclusion.get()) {
            logger.debug("NODE {}: SECURITY_2_INC State=NONCE_GET_RECEIVED", getNode().getNodeId());
        }
        Map<String, Object> response = CommandClassSecurity2V1.parseNonceGet(getNode().getNodeId(),
                payload.getPayloadBuffer());
        int counterFromMessage = (int) response.get("SEQUENCE_NUMBER");
        if (validateCounter(counterFromMessage) == false) {
            // Counter was identical to one which was recently received, ignore it
            return;
        }
        buildAndSendNonceReport(PreAgreedNonceType.SPAN);
    }

    private void buildAndSendNonceReport(PreAgreedNonceType nonceType) {
        boolean mpanOutOfSync = nonceType == PreAgreedNonceType.MPAN;
        boolean spanOutOfSync = nonceType == PreAgreedNonceType.SPAN;
        if (lastREISentToNode != null) {
            logger.debug("NODE {}: Overwriting old nonce data {}", getNode().getNodeId(),
                    SerialMessage.bb2hex(lastREISentToNode));
        }
        lastREISentToNode = new byte[ENTROPHY_INPUT_SIZE];
        getCryptoProvider().fillFromPrng(lastREISentToNode);
        // The SPAN table entry now holds our REI, so the previous SPAN is no longer valid
        spanStorage.invalidate();

        // CC:009F.01.01.11.004 A sending node MUST specify a unique sequence number starting from a random value. Each
        // message MUST carry an increment of the value carried in the previous outgoing message.
        // Reply with the Nonce Report
        try {
            getController().enqueueNonce(new ZWaveCommandClassTransactionPayloadBuilder(getNode().getNodeId(),
                    CommandClassSecurity2V1.buildNonceReport(getNode().getNodeId(),
                            getAndIncrementOutboundSequenceNumber(), spanOutOfSync, mpanOutOfSync, lastREISentToNode))
                    .withPriority(TransactionPriority.NonceResponse).build());
            updateLastResponseQueuedAt(SECURITY_2_NONCE_REPORT);
        } catch (IOException e) {
            logger.error("NODE {}: error building NONCE_REPORT", getNode().getNodeId(), e);
            continueSecureInclusion.set(false);
        }
    }

    @ZWaveResponseHandler(id = CommandClassSecurity2V1.SECURITY_2_NONCE_REPORT, name = "SECURITY_2_COMMANDS_NONCE_REPORT")
    public void handleNonceReport(ZWaveCommandClassPayload payload, int endpoint) {
        if (performingSecureInclusion.get()) {
            logger.debug("NODE {}: SECURITY_2_INC State=NONCE_REPORT_RECEIVED", getNode().getNodeId());
        }
        Map<String, Object> response = CommandClassSecurity2V1.parseNonceReport(getNode().getNodeId(),
                payload.getPayloadBuffer());
        int counterFromMessage = (int) response.get("SEQUENCE_NUMBER");
        if (!validateCounter(counterFromMessage)) {
            // Counter was identical to one which was recently received, ignore it
            return;
        }
        boolean sosSet = (boolean) response.get("SOS");
        boolean mosSet = (boolean) response.get("MOS");

        byte[] receiverEntropyInput = (byte[]) response.get("NONCE");
        if (sosSet) {
            if (receiverEntropyInput == null) {
                logger.debug("NODE {}: SECURITY_2_ERR Error handling NONCE_REPORT, SOS bit set without nonce",
                        getNode().getNodeId());
                return;
            }
            boolean solicited = nonceGetOutstanding;
            nonceGetOutstanding = false;
            if (lastMessageEncapsulated != null || solicited) {
                /*
                 * Either
                 * 1) we prepared to send an encapsulated message but didn't have a SPAN, so we sent a NONCE_GET and
                 * this was the reply. We now have what we need to send, so send it
                 * OR
                 * 2) we sent an encapsulated message but the node couldn't decrypt it. Per CC:009F.01.00.11.01D they
                 * sent us this message. So now we resend it
                 */
                byte[] newSenderEntropyInput = new byte[ENTROPHY_INPUT_SIZE];
                getCryptoProvider().fillFromPrng(newSenderEntropyInput);
                // Assumes the strongest key is in use when not using the temp key
                ZWaveKeyType keyInUse = determineKeyTypeInUse();
                SecureRandom newSpanGenerator;
                try {
                    newSpanGenerator = getCryptoProvider().instantiateSpan(newSenderEntropyInput, receiverEntropyInput,
                            personalizationStringFor(keyInUse));
                } catch (ZWaveCryptoException e) {
                    logger.error("NODE {}: error instantiating SPAN, cannot build encapsulated command",
                            getNode().getNodeId(), e);
                    return;
                }
                spanStorage.establish(keyInUse, newSpanGenerator);
                if (solicited && performingSecureInclusion.get() == false) {
                    // The transaction manager sends the transaction which needed this SPAN
                    pendingSpanSenderEntropyInput = newSenderEntropyInput;
                    return;
                }
                if (lastMessageEncapsulated == null) {
                    return;
                }
                Map<ZWaveS2EncapsulationExtensionType, byte[]> extensionToDataTable = Collections
                        .singletonMap(ZWaveS2EncapsulationExtensionType.SPAN, newSenderEntropyInput);
                byte[] encapsulated = securelyEncapsulateTransaction(lastMessageEncapsulated, extensionToDataTable);
                if (encapsulated == null) {
                    logger.error("NODE {}: SECURITY_2_ERR Error building encapsulated command after NONCE_REPORT",
                            getNode().getNodeId());
                    continueSecureInclusion.set(false);
                    return;
                }
                enqueueEncapsulated(lastMessageEncapsulated, encapsulated);
            }
        } else if (mosSet) {
            logger.error("NODE {}: received NONCE_REPORT MOS but SECURITY_2 multicast is currently unsupported",
                    getNode().getNodeId());
            continueSecureInclusion.set(false);
        }
    }

    /**
     * 3.6.4.4.2 Generate the Additional Authenticated Data (AAD) for AES CCM encryption and decryption
     *
     * @param destinationTag The use of this field depends on the actual frame. CC:009F.01.00.11.00A
     *            If the field is used for a Singlecast frame, this field MUST carry the Receiver NodeID.
     *            If the field is used for an S2 Multicast frame, this field MUST carry the S2 Multicast
     *            Group ID.
     * @param messageLength The total length in bytes of the Security 2 Message Encapsulation Command
     * @param extensionData CC:009F.01.00.11.00B This field MUST contain all non-encrypted extension objects.
     *            CC:009F.01.00.11.00C This field MUST include the Length and Type fields prepending the
     *            actual data of each extension
     *
     * @return the AAD data
     * @throws IOException
     */
    private byte[] generateCcmAeadData(int senderNodeId, int destinationTag, short messageLength, int sequenceNumber,
            boolean hasExtension, boolean hasEncryptedExtension, byte[] extensionData) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(30);
        // CC:009F.01.00.11.009 The following data structure MUST be used as AAD input for each CCM operation.
        baos.write(senderNodeId);
        baos.write(destinationTag);
        baos.write(getHomeIdBytes());
        baos.write(ByteBuffer.allocate(2).putShort(messageLength).array());
        baos.write(sequenceNumber);
        BitSet bitmask = new BitSet(8); // All zeros/unset, reserved are high 6 bits
        bitmask.set(0, hasExtension);
        bitmask.set(1, hasEncryptedExtension);
        CommandClassSecurity2V1.writeBitmask(bitmask, baos);
        baos.write(extensionData);
        return baos.toByteArray();
    }

    private synchronized byte getAndIncrementOutboundSequenceNumber() {
        // CC:009F.01.01.11.004 start from a random value
        if (outgoingSequenceCounter == null) {
            outgoingSequenceCounter = new AtomicInteger(INSECURE_RANDOM.nextInt(100 - 1) + 1);
        }
        return (byte) outgoingSequenceCounter.getAndIncrement();
    }

    @Override
    public byte[] decapsulateSecurityMessage(byte[] payloadBuffer) {
        // There are un-encrypted fields in the encapsulated message, parse those out first
        Map<String, Object> response = CommandClassSecurity2V1
                .handleSecurity2DecapsulationUnencyptedPortions(getNode().getNodeId(), payloadBuffer);
        if (response.isEmpty()) { // parse error
            logger.debug("NODE {}: SECURITY_2_ERR S2 decapsulation error, message dropped: command class parse error",
                    getNode().getNodeId());
            return null;
        }
        boolean hasExtension = (boolean) response.get("HAS_PLAINTEXT_EXTENSION");
        boolean hasEncryptedExtension = (boolean) response.get("HAS_ENCRYPTED_EXTENSION");
        int sequenceNumber = (int) response.get("SEQUENCE");
        if (validateCounter(sequenceNumber) == false) {
            // Counter was identical to one which was recently received, ignore it
            return null;
        }
        byte[] senderEntrophyInput = (byte[]) response.get("SPAN_SENDER_ENTROPHY");
        /*
         * CC:009F.01.00.11.00B This field MUST contain all non-encrypted extension objects.
         * CC:009F.01.00.11.00C This field MUST include the Length and Type fields prepending the actual data of each
         * extension
         */
        byte[] nonEncryptedExtensionBytes = (byte[]) response.get("EXTENSION_BYTES");
        byte[] cipherBytes = (byte[]) response.get("ENCRYPTED_BYTES");

        byte[] aad = null;

        try {
            // Decrypt the ciphertext using AES CCM
            int destinationTag = getControllerNodeId(); // Singlecast frame is all we support, so the Receiver NodeID
                                                        // which
            // is that of the controller
            int messageLength = payloadBuffer.length;
            aad = generateCcmAeadData(getNode().getNodeId(), destinationTag, (short) messageLength, sequenceNumber,
                    hasExtension, hasEncryptedExtension, nonEncryptedExtensionBytes);
        } catch (IOException e) {
            logger.error(
                    "NODE {}: Error decapsulating security message with COMMAND_CLASS_SECURITY_2: error building AAD",
                    getNode().getNodeId(), e);
            return null;
        }

        if (senderEntrophyInput != null) {
            // @formatter:off
            /*
             * CC:009F.01.00.11.01F
             * If a SPAN Extension is present, the Receiver MUST:
             *      i. Instantiate a new SPAN Generator using the Receiver’s Entropy Input stored locally and the Sender’s Entropy Input just received.
             *      ii. Store the inner SPAN state in a SPAN table entry with the Sender as Peer NodeID.
             *      iii. Generate a SPAN by running the NextNonce function on the newly instantiated inner SPAN state.
             *      iv. Attempt authentication with the SPAN.
             *      v. If the authentication succeeds, skip to step 5.
             *      vi. If the authentication fails, the Receiver MUST go to step 2
             */
            // @formatter:on
            if (lastREISentToNode == null) {
                logger.debug(
                        "NODE {}: SECURITY_2_ERR S2 decapsulation error: node sent SEI but lastNonceGenerated is null",
                        getNode().getNodeId());
                return resyncSpanAfterDecryptionFailure();
            }
            /*
             * The encapsulation command does not identify the key, so try each key the node may be using. During
             * inclusion that is the temporary key or the key currently being exchanged (NETWORK_KEY_VERIFY)
             */
            for (ZWaveKeyType candidateKey : candidateKeysForNewSpan()) {
                try {
                    SecureRandom inboundSpanGenerator = getCryptoProvider().instantiateSpan(senderEntrophyInput,
                            lastREISentToNode, personalizationStringFor(candidateKey));
                    byte[] nonce = new byte[SPAN_NONCE_SIZE];
                    inboundSpanGenerator.nextBytes(nonce);
                    byte[] plaintext = getCryptoProvider().decryptWithAesCcm(cipherBytes, ccmKeyFor(candidateKey),
                            candidateKey, nonce, aad);
                    spanStorage.establish(candidateKey, inboundSpanGenerator);
                    // Clear the REI since we used the data to build the SPAN
                    lastREISentToNode = null;
                    decryptionResyncsSinceLastSuccess = 0;
                    logger.debug("NODE {}: SECURITY_2_RXD {}", getNode().getNodeId(), SerialMessage.bb2hex(plaintext));
                    return plaintext;
                } catch (ZWaveCryptoException e) {
                    logger.debug("NODE {}: decryption of new SPAN with key {} failed because of {}",
                            getNode().getNodeId(), candidateKey, e.getMessage());
                }
            }
        } else if (spanStorage.isEstablished()) {
            /*
             * Attempt to decrypt the message with the current nonce. If that fails, try other nonces
             *
             * CC:009F.01.00.12.003 If the Receiver is unable to authenticate the singlecast message with the current
             * SPAN, the Receiver SHOULD try decrypting the message with one or more of the following SPAN values,
             * stopping when decryption is successful or the maximum number of iterations is reached. The maximum
             * number of iterations performed by a receiving node MUST be in the range 1..5.
             */
            ZWaveKeyType keyForDecryption = spanStorage.getKeyType();
            for (int i = 0; i < 5; i++) {
                try {
                    byte[] nonce = spanStorage.getNextIv();
                    byte[] plaintext = getCryptoProvider().decryptWithAesCcm(cipherBytes, ccmKeyFor(keyForDecryption),
                            keyForDecryption, nonce, aad);
                    decryptionResyncsSinceLastSuccess = 0;
                    logger.debug("NODE {}: SECURITY_2_RXD {}", getNode().getNodeId(), SerialMessage.bb2hex(plaintext));
                    return plaintext;
                } catch (ZWaveCryptoException e) {
                    logger.debug(
                            "NODE {}: decryption attempt with key {} and nonce #{} failed because of {}, trying next nonce",
                            getNode().getNodeId(), keyForDecryption, i, e.getMessage());
                }
            }
        }

        return resyncSpanAfterDecryptionFailure();
    }

    /**
     * CC:009F.01.00.11.01D If the maximum number of iterations is reached without successful decryption, a Nonce
     * Report MUST be sent to the Sender with the SOS flag set and containing a new REI. At the same time, the
     * Receiver MUST invalidate the SPAN table entry for the Sender NodeID.
     * CC:009F.01.00.11.020 If authentication of a new SPAN fails, the Receiver MUST go to step 2 (send a Nonce Report)
     *
     * @return always null since the message could not be decrypted
     */
    private byte[] resyncSpanAfterDecryptionFailure() {
        if (decryptionResyncsSinceLastSuccess >= MAX_CONSECUTIVE_DECRYPTION_RESYNCS) {
            // The node is not able to use any SPAN we give it, most likely the keys don't match
            spanStorage.invalidate();
            if (performingSecureInclusion.get()) {
                continueSecureInclusion.set(false);
                logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=DECRYPT_ERROR after {} SPAN resyncs",
                        getNode().getNodeId(), decryptionResyncsSinceLastSuccess);
            } else {
                logger.error("NODE {}: SECURITY_2_ERR Decryption failed after {} SPAN resyncs, message dropped",
                        getNode().getNodeId(), decryptionResyncsSinceLastSuccess);
            }
            return null;
        }
        decryptionResyncsSinceLastSuccess++;
        logger.debug(
                "NODE {}: SECURITY_2_ERR Decryption failed, resyncing SPAN by sending NONCE_REPORT with SOS (attempt {} of {})",
                getNode().getNodeId(), decryptionResyncsSinceLastSuccess, MAX_CONSECUTIVE_DECRYPTION_RESYNCS);
        // Generates a new REI and invalidates the SPAN
        buildAndSendNonceReport(PreAgreedNonceType.SPAN);
        return null;
    }

    public static boolean doesCommandRequireSecurityEncapsulation(int commandKey) {
        boolean requiresSecurity = SECURITY_EXEMPT_COMMANDS.contains(commandKey) == false;
        logger.trace("command 0x{} requires security={}  int={} exempt list={}",
                String.format("%02X", commandKey & 0xFF), requiresSecurity, commandKey, SECURITY_EXEMPT_COMMANDS);
        return requiresSecurity;
    }

    /**
     * This is called from the transaction manager. A SPAN established from a NONCE_REPORT it solicited is sent in a
     * SPAN extension
     */
    @Override
    public byte[] securelyEncapsulateTransaction(byte[] payload) {
        byte[] senderEntropyInput = pendingSpanSenderEntropyInput;
        pendingSpanSenderEntropyInput = null;
        if (senderEntropyInput != null) {
            return securelyEncapsulateTransaction(payload,
                    Collections.singletonMap(ZWaveS2EncapsulationExtensionType.SPAN, senderEntropyInput));
        }
        return securelyEncapsulateTransaction(payload, Collections.emptyMap());
    }

    @Override
    public boolean isNonceAvailable() {
        return spanStorage.isEstablishedFor(determineKeyTypeInUse());
    }

    @Override
    public ZWaveMessagePayloadTransaction buildSecurityNonceGet() {
        nonceGetOutstanding = true;
        ZWaveCommandClassTransactionPayload payload = new ZWaveCommandClassTransactionPayloadBuilder(
                getNode().getNodeId(),
                CommandClassSecurity2V1.buildNonceGet(getNode().getNodeId(), getAndIncrementOutboundSequenceNumber()))
                .withExpectedResponseCommand(CommandClassSecurity2V1.SECURITY_2_NONCE_REPORT)
                .withPriority(TransactionPriority.Immediate).build();
        return payload;
    }

    /**
     * CC:009F.01.00.11.00F The SPAN CTR_DRBG is instantiated with TempPersonalizationString during inclusion and with
     * the PersonalizationString derived from the permanent network key otherwise
     */
    @VisibleForTesting
    byte[] personalizationStringFor(ZWaveKeyType keyType) throws ZWaveCryptoException {
        if (keyType == ZWaveKeyType.S2_TEMP) {
            if (tempPersonalizationString == null) {
                throw new ZWaveCryptoException("TempPersonalizationString has not been derived");
            }
            return tempPersonalizationString;
        }
        return ZWaveCryptoOperations.deriveNetworkKeys(securityNetworkKeys.getKey(keyType)).personalizationString();
    }

    /**
     * TempKeyCCM during inclusion, otherwise the KeyCCM derived from the permanent network key per
     * CC:009F.01.00.11.090
     */
    @VisibleForTesting
    SecretKey ccmKeyFor(ZWaveKeyType keyType) throws ZWaveCryptoException {
        if (keyType == ZWaveKeyType.S2_TEMP) {
            if (tempAesCcmKey == null) {
                throw new ZWaveCryptoException("TempKeyCCM has not been derived");
            }
            return tempAesCcmKey;
        }
        return ZWaveCryptoOperations.deriveNetworkKeys(securityNetworkKeys.getKey(keyType)).keyCcm();
    }

    /**
     * Keys to try, in order, when the node establishes a new SPAN
     */
    @VisibleForTesting
    List<ZWaveKeyType> candidateKeysForNewSpan() {
        List<ZWaveKeyType> candidates = new ArrayList<>();
        if (performingSecureInclusion.get()) {
            if (tempAesCcmKey != null) {
                candidates.add(ZWaveKeyType.S2_TEMP);
            }
            if (pairingKeyInUse != ZWaveKeyType.S2_TEMP) {
                candidates.add(pairingKeyInUse);
            }
        } else if (grantedKeysList != null) {
            candidates.addAll(grantedKeysList);
        }
        return candidates;
    }

    /**
     * Discard the temporary keys once bootstrapping has completed so the permanent keys are used from then on
     */
    public void completeSecureInclusion() {
        tempAesCcmKey = null;
        tempPersonalizationString = null;
        kexReportReceivedFromNode = null;
        pairingKeyInUse = ZWaveKeyType.S2_TEMP;
        // The SPAN is bound to the temporary key, a new one is needed for the permanent key
        spanStorage.invalidate();
        performingSecureInclusion.set(false);
    }

    private ZWaveKeyType determineKeyTypeInUse() {
        ZWaveKeyType keyTypeInUse = ZWaveKeyType.S2_TEMP;
        if (tempAesCcmKey == null) {
            keyTypeInUse = grantedKeysList.get(0);
        }
        return keyTypeInUse;
    }

    @VisibleForTesting
    byte[] securelyEncapsulateTransaction(byte[] payload,
            Map<ZWaveS2EncapsulationExtensionType, byte[]> extensionToDataTable) {
        logger.debug("NODE {}: Creating command message SECURITY_2_MESSAGE_ENCAPSULATION version 1",
                getNode().getNodeId());

        if (performingSecureInclusion.get() == false) {
            // Store a copy of the message in case the node can't decrypt and we need to resend
            // OR we don't have a SPAN
            this.lastMessageEncapsulated = payload;
        }

        /*
         * Before we start gathering data to encrypt, make sure we have a SPAN
         */
        ZWaveKeyType keyTypeInUse = determineKeyTypeInUse();
        if (spanStorage.isEstablishedFor(keyTypeInUse) == false) {
            // ZWaveTransactionManager checked this before invoking this method, fail
            logger.error(
                    "NODE {}: SECURITY_2_ERR SPAN outbound generator does not exist, abort S2 message security encap",
                    getNode().getNodeId());
            return null;
        }

        ByteArrayOutputStream outputData = new ByteArrayOutputStream();
        outputData.write(COMMAND_CLASS_KEY);
        outputData.write(SECURITY_2_MESSAGE_ENCAPSULATION);

        List<ZWaveS2EncapsulationExtensionType> unencryptedExtensionList = extensionToDataTable.keySet().stream()
                .filter(t -> !t.isEncrypted()).collect(Collectors.toList());
        List<ZWaveS2EncapsulationExtensionType> encryptedExtensionList = extensionToDataTable.keySet().stream()
                .filter(t -> t.isEncrypted()).collect(Collectors.toList());
        boolean hasUnencryptedExtension = !unencryptedExtensionList.isEmpty();
        boolean hasEncryptedExtension = !encryptedExtensionList.isEmpty();

        // Sequence Number (1 byte)
        int sequenceNumber = getAndIncrementOutboundSequenceNumber();
        outputData.write(sequenceNumber);

        // 8 bits: Extension / Encrypted Extension / Reserved
        BitSet bitmask = new BitSet(8); // All zeros/unset
        if (hasUnencryptedExtension) {
            bitmask.set(0);
        }
        if (hasEncryptedExtension) {
            bitmask.set(1);
        }
        writeBitmask(bitmask, outputData);

        try {
            byte[] unencryptedExtensionBuffer = buildExtensionBuffer(unencryptedExtensionList, extensionToDataTable);
            outputData.write(unencryptedExtensionBuffer);
            // Build data to encrypt
            ByteArrayOutputStream dataToEncrypt = new ByteArrayOutputStream();
            dataToEncrypt.write(buildExtensionBuffer(encryptedExtensionList, extensionToDataTable));
            dataToEncrypt.write(payload);

            byte[] iv = spanStorage.getNextIv();
            /*
             * Build the AAD - note that unlike typical AEAD crypto structures, the AAD is NOT included in the structure
             * for ZWave.
             * Instead, the AAD is computed by each side independently. See 3.6.4.4 AES-128 CCM Encryption and
             * Authentication
             */
            byte[] tempAad = generateCcmAeadData(getControllerNodeId(), getNode().getNodeId(), (short) 0,
                    sequenceNumber, hasUnencryptedExtension, hasEncryptedExtension, unencryptedExtensionBuffer);
            // Before we can build the real AAD, we need to compute the message length, which requires the AAD
            int ciphertextLength = getCryptoProvider().computeAesCcmOutputSize(dataToEncrypt.size(), iv, tempAad);
            // Now that we have the size of the ciphertext, create the real aad with true message length
            int messageLength = outputData.size() + ciphertextLength;
            byte[] messageLengthBuffer = ByteBuffer.allocate(2).putShort((short) messageLength).array();
            byte[] aad = tempAad;
            System.arraycopy(messageLengthBuffer, 0, aad, 6, 2);

            SecretKey encryptionKey = ccmKeyFor(keyTypeInUse);
            byte[] cipherBytes = getCryptoProvider().encryptWithAesCcm(dataToEncrypt.toByteArray(), encryptionKey,
                    keyTypeInUse, iv, aad);
            outputData.write(cipherBytes);
            if (payload.length >= 3 && (payload[0] & 0xFF) == COMMAND_CLASS_KEY
                    && (payload[1] & 0xFF) == SECURITY_2_NETWORK_KEY_REPORT) {
                logger.debug("NODE {}: SECURITY_2_TXD {}[REDACTED]", getNode().getNodeId(),
                        SerialMessage.bb2hex(Arrays.copyOf(payload, 3)));
            } else {
                logger.debug("NODE {}: SECURITY_2_TXD {}", getNode().getNodeId(), SerialMessage.bb2hex(payload));
            }
            return outputData.toByteArray();
        } catch (ZWaveCryptoException | IOException e) {
            logger.error("NODE {}: Error encapsulating security message with COMMAND_CLASS_SECURITY_2",
                    getNode().getNodeId(), e);
            return null;
        }
    }

    private byte[] buildExtensionBuffer(List<ZWaveS2EncapsulationExtensionType> extensionList,
            Map<ZWaveS2EncapsulationExtensionType, byte[]> extensionToDataTable) throws IOException {
        ByteArrayOutputStream outputData = new ByteArrayOutputStream();
        for (int i = 0; i < extensionList.size(); i++) {
            ZWaveS2EncapsulationExtensionType extensionType = extensionList.get(i);
            byte[] bytes = extensionToDataTable.get(extensionType);
            int length = 2 + bytes.length; // This field specifies the length of this extension, in bytes, including the
                                           // “Extension Length” field
            outputData.write(length);
            // 8 bits: Extension type (6) / critical / more to follow
            BitSet bitmask = BitSet.valueOf(new byte[] { extensionType.asByte() });
            bitmask.set(6, extensionType.isCritical());
            bitmask.set(7, (i + 1) < extensionList.size());
            writeBitmask(bitmask, outputData);
            outputData.write(bytes);
        }
        return outputData.toByteArray();
    }

    @Override
    public void setNetworkKeys(ZWaveSecurityNetworkKeys securityNetworkKeys) {
        this.securityNetworkKeys = securityNetworkKeys;
    }

    @Override
    public String getAbbreviation() {
        return "S2";
    }
    /* ********************************************************************************/
    /* ********************************************************************************/
    /* ********************************************************************************/
    /* ************************** INCLUSION ONLY LOGIC ********************************/
    /* ********************************************************************************/
    /* ********************************************************************************/
    /* ********************************************************************************/
    /* ********************************************************************************/

    /**
     * Step 1: Network inclusion completed
     * Step 2: A->B : KEX Get
     *
     * See CC:009F.01.00.11.057 and CC:009F.01.06.11.001
     */
    public ZWaveMessagePayloadTransaction buildKexGetMessage() {
        // Do not set withExpectedResponseCommand(KEX_REPORT): the joining node may reply (and retransmit per spec)
        // before the controller delivers the SendData callback that moves the transaction from WAIT_REQUEST to
        // WAIT_DATA, which would cause ZWaveTransactionManager to miss the reply and time out. Callers await
        // KEX_REPORT via waitForKexReportFromNode().
        ZWaveCommandClassTransactionPayload payload = new ZWaveCommandClassTransactionPayloadBuilder(
                getNode().getNodeId(), CommandClassSecurity2V1.buildKexGet(getNode().getNodeId()))
                .withPriority(TransactionPriority.Immediate).build();
        return payload;
    }

    /**
     * Step 3. B->A : KEX Report : Sent as response to the KEX Get command
     * see CC:009F.01.00.11.05
     *
     */
    @SuppressWarnings("unchecked")
    @ZWaveResponseHandler(id = CommandClassSecurity2V1.KEX_REPORT, name = "KEX_REPORT")
    public void handleSecurity2KexReport(ZWaveCommandClassPayload payload, int endpoint) {
        if (performingSecureInclusion.get()) {
            logger.debug("NODE {}: SECURITY_2_INC State=KEX_REPORT_RECEIVED", getNode().getNodeId());
        } else {
            logger.error("NODE {}: received KEX_REPORT but not in secure inclusion mode", getNode().getNodeId());
            return;
        }
        Map<String, Object> response = CommandClassSecurity2V1.parseSecurity2KexReportOrKexSet(getNode().getNodeId(),
                payload.getPayloadBuffer(), true);

        Boolean clientSideAuthenticationBit = (Boolean) response.get("CLIENT_SIDE_AUTHENTICATION");
        Boolean echoBit = (Boolean) response.get("ECHO");

        List<ZWaveS2KexScheme> supportedKexSchemesList = (List<ZWaveS2KexScheme>) response.get("SUPPORTED_KEX_SCHEMES");
        List<ZWaveS2ECDHProfile> supportedEcdhProfilesList = (List<ZWaveS2ECDHProfile>) response
                .get("SUPPORTED_ECDH_PROFILES");
        List<ZWaveKeyType> requestedKeyTypeList = (List<ZWaveKeyType>) response.get("REQUESTED_KEYS");

        logger.debug("NODE {}: requestedKeyTypeList {}", getNode().getNodeId(), requestedKeyTypeList);
        ZWaveKexData currentKexReportData = null;
        try {
            currentKexReportData = validateKexReport(clientSideAuthenticationBit, echoBit, supportedKexSchemesList,
                    supportedEcdhProfilesList, requestedKeyTypeList);
        } catch (ZWaveProtocolViolationException e) {
            logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=SPEC_VIOLATION {}", getNode().getNodeId(),
                    e.getMessage());
            protocolViolationException = e;
            abortSecureInclusion();
            return;
        }

        // Echo bit must be false / 0
        if (echoBit) {
            logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=KEX_REPORT_ECHO_1", getNode().getNodeId());
            abortSecureInclusion();
            return;
        }
        synchronized (kexDataLock) {
            this.kexReportDataFromNode = currentKexReportData;
            this.kexReportReceivedFromNode = currentKexReportData;
            kexDataLock.notifyAll();
        }
        // ZWaveNodeInitStageAdvancer will decide which keys to grant and trigger a send of KEX_SET
    }

    private ZWaveKexData validateKexReport(Boolean csaBit, Boolean echoBit,
            List<ZWaveS2KexScheme> supportedKexSchemesList, List<ZWaveS2ECDHProfile> supportedEcdhProfilesList,
            List<ZWaveKeyType> requestedKeyTypeList) throws ZWaveProtocolViolationException {
        // request CSA bit
        if (csaBit == null) {
            throw new ZWaveProtocolViolationException("KEX_REPORT csa bit was null");
        }
        /*
         * CC:009F.01.05.11.019 This flag MUST be set to 0 if none of the S2 Authenticated and S2 Access Control
         * Security Classes are requested
         *
         * CC:009F.01.05.11.01A This flag MUST be set to 0 if the sending node has a DSK label printed on itself.
         *
         * CC:009F.01.05.11.01B This flag MUST be set to 1 by a node only if it has been OTA firmware upgraded to
         * support S2 and requests S2 Authenticated or S2 Access Control Security Class
         */
        if (csaBit && requestedKeyTypeList.stream().anyMatch(ZWaveKeyType::isAuthenticated) == false) {
            throw new ZWaveProtocolViolationException(
                    "KEX_REPORT CSA bit set but no authenticated key requested " + requestedKeyTypeList,
                    ZWaveS2FailType.KEX_FAIL_KEX_KEY);
        }

        // ECHO bit
        if (echoBit == null) {
            throw new ZWaveProtocolViolationException("KEX_REPORT echo bit was null");
        }

        // Supported KEX Schemes
        // CC:009F.01.05.11.00F A node supported the Security 2 Command Class MUST support KEX Scheme 1.
        if (supportedKexSchemesList.contains(ZWaveS2KexScheme._1)) {
            // All good, nothing to do
        } else {
            throw new ZWaveProtocolViolationException(
                    "KEX_REPORT No common KEX schemes found " + supportedKexSchemesList,
                    ZWaveS2FailType.KEX_FAIL_KEX_SCHEME);
        }

        // Supported ECDH profiles
        // CC:009F.01.05.11.014 Curve25519 MUST be supported by a node supporting the Security 2 Command Class.
        if (supportedEcdhProfilesList.isEmpty() || !supportedEcdhProfilesList.contains(ZWaveS2ECDHProfile.Curve25519)) {
            throw new ZWaveProtocolViolationException(
                    "KEX_REPORT No common ECDH profiles found in " + supportedEcdhProfilesList,
                    ZWaveS2FailType.KEX_FAIL_KEX_CURVES);
        }

        // Requested keys
        // CC:009F.01.05.11.018 A node supporting the Security 2 Command Class MUST support at least one Key. A
        // node may support multiple keys.
        if (requestedKeyTypeList.isEmpty()) {
            throw new ZWaveProtocolViolationException("KEX_REPORT No keys requested" + requestedKeyTypeList,
                    ZWaveS2FailType.KEX_FAIL_KEX_KEY);
        }

        // Everything checked out, return the holder object
        return new ZWaveKexData(csaBit, supportedKexSchemesList, supportedEcdhProfilesList, requestedKeyTypeList);
    }

    /**
     * Step 5. A->B : KEX Set : The KEX Set Command contains parameters selected by Node A. The list of class keys
     * MAY be reduced to a subset of the list that was requested in the previous KEX Report from Node B.
     * see CC:009F.01.00.13.008
     *
     * 3.6.7.3 Security 2 KEX Set Command
     * <p/>
     * 1) During initial key exchange this command is used by an including node to grant network keys to a joining node.
     * The joining node subsequently requests the granted keys once a temporary secure channel has been established. The
     * including node MUST send the command non-securely.
     *
     * @return
     */
    public ZWaveMessagePayloadTransaction buildKexSetMessageForInitialKeyExchange(ZWaveKexData kexSetData) {
        this.kexSetDataSentToNode = kexSetData;
        synchronized (kexDataLock) {
            this.deviceEcdhPublicKeyBytes = null;
        }
        // Do not set withExpectedResponseCommand(PUBLIC_KEY_REPORT): the joining node may reply (and retransmit per
        // spec) before the controller delivers the SendData callback that moves the transaction from WAIT_REQUEST to
        // WAIT_DATA, which would cause ZWaveTransactionManager to miss the reply and time out. Callers await
        // PUBLIC_KEY_REPORT via waitForPublicKeyReportFromNode().
        ZWaveCommandClassTransactionPayload payload = new ZWaveCommandClassTransactionPayloadBuilder(
                getNode().getNodeId(), CommandClassSecurity2V1.buildKexSet(getNode().getNodeId(), kexSetData))
                .withPriority(TransactionPriority.Immediate).build();
        return payload;
    }

    /**
     * Step 7: B->A : Public Key B Public Key B is the Elliptic Curve Public Key of Node B and is used for the ECDH Key
     * Exchange. See CC:009F.01.00.11.091
     */
    @ZWaveResponseHandler(id = CommandClassSecurity2V1.PUBLIC_KEY_REPORT, name = "PUBLIC_KEY_REPORT")
    public void handlePublicKeyReport(ZWaveCommandClassPayload payload, int endpoint) {
        if (performingSecureInclusion.get() == false) {
            logger.error("NODE {}: received PUBLIC_KEY_REPORT but not in secure inclusion mode", getNode().getNodeId());
            return;
        }
        Map<String, Object> responseTable = CommandClassSecurity2V1.parsePublicKeyReport(getNode().getNodeId(),
                payload.getPayloadBuffer());

        // Including node: 1 bit
        Boolean includingNodeFlag = (Boolean) responseTable.get("INCLUDING_NODE");
        if (includingNodeFlag) {
            // CC:009F.01.08.11.006 The including node MUST abort S2 bootstrapping if this flag is set to ‘1’ in a
            // received command
            logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=SPEC_VIOLOATION INCLUDING_NODE bit was set to 1",
                    getNode().getNodeId());
            abortSecureInclusion();
            return;
        }

        byte[] tempDeviceEcdhPublicKeyBytes = (byte[]) responseTable.get("NODE_PUBLIC_KEY_BYTES");
        // CC:009F.01.00.11.0A7 If authentication is used, the DSK bytes 1..2 MUST be obfuscated by zeros.
        // CC:009F.01.08.11.00B If no authentication is used (S2 Unauthenticated and/or S0 classes are granted only),
        // both joining and including nodes ECDH Public Keys MUST be transmitted in their integrality
        if (keysThatNeedToBeSent.get(0).isAuthenticated()
                && (tempDeviceEcdhPublicKeyBytes[0] != 0 || tempDeviceEcdhPublicKeyBytes[1] != 0)) {
            logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=DSK_BYTES_NOT_OBFUSCATED",
                    getNode().getNodeId());
            abortSecureInclusion();
            return;
        }

        // CC:009F.01.08.11.007 The public key MUST be unique for each node. The length of this field is determined by
        // the chosen ECDH profile. Refer to Table 18.
        synchronized (kexDataLock) {
            this.deviceEcdhPublicKeyBytes = tempDeviceEcdhPublicKeyBytes;
            kexDataLock.notifyAll();
        }
    }

    public ZWaveMessagePayloadTransaction buildPublicKeyReportMessage(byte[] ourPublicKeyBytes) throws IOException {
        ZWaveCommandClassTransactionPayload payload = new ZWaveCommandClassTransactionPayloadBuilder(
                getNode().getNodeId(),
                CommandClassSecurity2V1.buildPublicKeyReport(getNode().getNodeId(), ourPublicKeyBytes))
                .withPriority(TransactionPriority.Immediate).build();
        return payload;
    }

    public ZWaveMessagePayloadTransaction buildFailMessage(ZWaveS2FailType failType) {
        return new ZWaveCommandClassTransactionPayloadBuilder(getNode().getNodeId(),
                CommandClassSecurity2V1.buildFail(getNode().getNodeId(), failType)).build();
    }

    private void updateLastResponseQueuedAt(int security2Command) {
        synchronized (responseQueuedLock) {
            responseQueuedAt.put(security2Command, System.currentTimeMillis());
            responseQueuedLock.notifyAll();
        }
    }

    /**
     * Step 15. All frames from the KEX_SET echo onwards, other than NONCE_GET/NONCE_REPORT and NETWORK_KEY_VERIFY,
     * MUST be encrypted with the temporary key. If there is no SPAN, request one and send once the NONCE_REPORT arrives
     */
    private void sendEncapsulatedDuringInclusion(byte[] plaintextPayload) {
        lastMessageEncapsulated = plaintextPayload;
        if (!isNonceAvailable()) {
            logger.debug("NODE {}: SECURITY_2_INC no SPAN established, sending NONCE_GET before 0x{}",
                    getNode().getNodeId(), String.format("%02X", plaintextPayload[1] & 0xFF));
            getController().enqueueNonce(buildSecurityNonceGet());
            return;
        }
        byte[] encapsulated = securelyEncapsulateTransaction(plaintextPayload, Collections.emptyMap());
        if (encapsulated == null) {
            logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=ENCAPSULATION_FAILED for 0x{}",
                    getNode().getNodeId(), String.format("%02X", plaintextPayload[1] & 0xFF));
            continueSecureInclusion.set(false);
            return;
        }
        enqueueEncapsulated(plaintextPayload, encapsulated);
    }

    private void enqueueEncapsulated(byte[] plaintextPayload, byte[] encapsulated) {
        getController().enqueueNonce(new ZWaveCommandClassTransactionPayloadBuilder(getNode().getNodeId(), encapsulated)
                .withPriority(TransactionPriority.Immediate).build());
        if ((plaintextPayload[0] & 0xFF) == COMMAND_CLASS_KEY) {
            updateLastResponseQueuedAt(plaintextPayload[1] & 0xFF);
        }
    }

    /**
     * Step 16. B->A : KEX Set (echo) : The KEX Set command received from Node A in step 5 is confirmed via the
     * temporary secure channel. See CC:009F.01.00.11.097
     */
    @SuppressWarnings("unchecked")
    @ZWaveResponseHandler(id = CommandClassSecurity2V1.KEX_SET, name = "KEX_SET")
    public void handleKexSet(ZWaveCommandClassPayload payload, int endpoint) {
        if (performingSecureInclusion.get() == false) {
            logger.error("NODE {}: received KEX_SET but not in secure inclusion mode", getNode().getNodeId());
            return;
        }
        logger.debug("NODE {}: SECURITY_2_INC State=KEX_SET_ECHO_RECEIVED", getNode().getNodeId());
        Map<String, Object> responseTable = CommandClassSecurity2V1
                .parseSecurity2KexReportOrKexSet(getNode().getNodeId(), payload.getPayloadBuffer(), false);
        // Step 16. B->A : KEX Set (echo) : The KEX Set command received from Node A in step 5 is confirmed via the
        // temporary secure channel. see CC:009F.01.00.11.097
        if (getNode().getSecurityCommandClasses() == null) {
            logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=KEX_SET_NOT_SECURE", getNode().getNodeId());
            continueSecureInclusion.set(false);
            return;
        }

        Boolean echoFlag = (Boolean) responseTable.get("ECHO");
        if (echoFlag == false) {
            logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=KEX_SET_INVALID echo=0", getNode().getNodeId());
            continueSecureInclusion.set(false);
            return;
        }
        Boolean requestCsaFlag = (Boolean) responseTable.get("CLIENT_SIDE_AUTHENTICATION");

        List<ZWaveS2KexScheme> kexSchemesList = (List<ZWaveS2KexScheme>) responseTable.get("SUPPORTED_KEX_SCHEMES");
        if (kexSchemesList.size() > 1) {
            // Exactly one bit MUST be set to 1 CC:009F.01.06.11.010
            logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=KEX_SET_INVALID mutliple kex schemes",
                    getNode().getNodeId());
            continueSecureInclusion.set(false);
            return;
        }

        List<ZWaveS2ECDHProfile> ecdhProfilesList = (List<ZWaveS2ECDHProfile>) responseTable
                .get("SUPPORTED_ECDH_PROFILES");
        if (ecdhProfilesList.size() > 1) {
            // Exactly one bit MUST be set to 1 CC:009F.01.06.11.011
            logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=KEX_SET_INVALID mutliple ecdh profiles",
                    getNode().getNodeId());
            continueSecureInclusion.set(false);
            return;
        }

        List<ZWaveKeyType> grantedKeyTypeList = (List<ZWaveKeyType>) responseTable.get("REQUESTED_KEYS");
        logger.debug("NODE {}: grantedKeyTypeList {}", getNode().getNodeId(), grantedKeyTypeList);

        ZWaveKexData kexSetEchoedData = new ZWaveKexData(requestCsaFlag, kexSchemesList, ecdhProfilesList,
                grantedKeyTypeList);
        if (this.kexSetDataSentToNode.equalsIgnoreEcho(kexSetEchoedData) == false) {
            logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=KEX_SET_AUTH_ECHO_MISMATCH",
                    getNode().getNodeId());
            continueSecureInclusion.set(false);
            protocolViolationException = new ZWaveProtocolViolationException("KEX_SET echo did not match transmission",
                    ZWaveS2FailType.KEX_FAIL_AUTH);
            return;
        }

        if (kexReportReceivedFromNode == null) {
            logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=KEX_REPORT_NOT_RECEIVED cannot echo KEX_REPORT",
                    getNode().getNodeId());
            continueSecureInclusion.set(false);
            return;
        }

        // Step 18. A->B : KEX Report (echo) : The KEX Report received from Node B in step 3 is confirmed via the
        // temporary secure channel
        sendEncapsulatedDuringInclusion(
                CommandClassSecurity2V1.buildKexReport(getNode().getNodeId(), kexReportReceivedFromNode));
    }

    /**
     * Step 20: B->A : Security 2 Network Key Get
     */
    @ZWaveResponseHandler(id = CommandClassSecurity2V1.SECURITY_2_NETWORK_KEY_GET, name = "SECURITY_2_NETWORK_KEY_GET")
    public void handleKeyGet(ZWaveCommandClassPayload payload, int endpoint) {
        if (performingSecureInclusion.get() == false) {
            logger.error("NODE {}: received NETWORK_KEY_GET but not in secure inclusion mode", getNode().getNodeId());
            return;
        }
        logger.debug("NODE {}: SECURITY_2_INC State=NETWORK_KEY_GET_RECEIVED", getNode().getNodeId());
        Map<String, Object> response = CommandClassSecurity2V1.parseNetworkKeyGet(getNode().getNodeId(),
                payload.getPayloadBuffer());
        // Requested keys
        List<ZWaveKeyType> requestedKeyTypeList = (List<ZWaveKeyType>) response.get("REQUESTED_KEYS");
        // CC:009F.01.09.11.007 This field is used to request a network key. Only one key MUST be requested at a
        // time, i.e. only 1 bit MUST be set to ‘1’. This field MUST be encoded according to Table 19
        if (requestedKeyTypeList.size() != 1) {
            logger.error(
                    "NODE {}: SECURITY_2_INC State=FAILED, Reason=SPEC_VIOLATION NETWORK_KEY_GET wrong number of keys requested: {}",
                    getNode().getNodeId(), requestedKeyTypeList.size());
            continueSecureInclusion.set(false);
            return;
        }
        ZWaveKeyType keyType = requestedKeyTypeList.get(0);
        // CC:009F.01.09.11.008 the requested key MUST have been granted in KEX_SET
        if (grantedKeysList == null || !grantedKeysList.contains(keyType)) {
            logger.error(
                    "NODE {}: SECURITY_2_INC State=FAILED, Reason=SPEC_VIOLATION NETWORK_KEY_GET requested {} but granted {}",
                    getNode().getNodeId(), keyType, grantedKeysList);
            abortSecureInclusion();
            return;
        }

        // Reply with NETWORK_KEY_REPORT
        byte[] keyBytes = securityNetworkKeys.getKey(keyType).getEncoded();
        if (keyBytes.length != 16) {
            logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=SPEC_VIOLATION network key wrong size: {}",
                    getNode().getNodeId(), keyBytes.length);
            continueSecureInclusion.set(false);
            return;
        }
        byte[] networkKeyReport;
        try {
            networkKeyReport = CommandClassSecurity2V1.buildNetworkKeyReport(getNode().getNodeId(), keyType, keyBytes);
        } catch (IOException e) {
            logger.error("NODE {}: SECURITY_2_INC error building NETWORK_KEY_REPORT", getNode().getNodeId(), e);
            continueSecureInclusion.set(false);
            return;
        }
        // Set the key in use since we know which key to use for decryption of the next message
        this.pairingKeyInUse = keyType;
        sendEncapsulatedDuringInclusion(networkKeyReport);
    }

    /**
     * Step 27. B->A : Security 2 Network Key Verify. See CC:009F.01.00.11.095
     * Step 28. A5: Node A MUST verify that it can successfully decrypt the Key Verify command using the newly exchanged
     * key. See CC:009F.01.00.11.06A
     */
    @SuppressWarnings("unchecked")
    @ZWaveResponseHandler(id = CommandClassSecurity2V1.SECURITY_2_NETWORK_KEY_VERIFY, name = "SECURITY_2_NETWORK_KEY_VERIFY")
    public void handleSecurity2NetworkKeyVerify(ZWaveCommandClassPayload payload, int endpoint) {
        if (performingSecureInclusion.get() == false) {
            logger.error("NODE {}: received NETWORK_KEY_VERIFY but not in secure inclusion mode",
                    getNode().getNodeId());
            return;
        }
        logger.debug("NODE {}: SECURITY_2_INC State=NETWORK_KEY_VERIFY_RECEIVED", getNode().getNodeId());
        // There is no payload for this command, successful decapsulation indicates success

        /*
         * Step 29. A->B : Security 2 Transfer End: If Node A is able to decrypt and verify the Key Verify command, it
         * MUST respond with Security 2 Transfer End with the field “Key verified” set to ‘1’
         */
        sendEncapsulatedDuringInclusion(CommandClassSecurity2V1.buildTransferEnd(getNode().getNodeId(), true));
    }

    /**
     * Step 30. B->A : Security 2 Transfer End : When Node B has no more keys to request it MUST finish the secure setup
     * by sending a Security 2 Transfer End command with the field “Key Request Complete” set to ‘1’. a. If this frame
     * is received before all keys have been requested, the controller MUST consider the S2 Bootstrapping process
     * failed. See CC:009F.01.00.11.06C
     */
    @SuppressWarnings("unchecked")
    public ZWaveCommandClassTransactionPayload getSecurityCommandsSupportedMessage() {
        ZWaveCommandClassTransactionPayload payload = new ZWaveCommandClassTransactionPayloadBuilder(
                getNode().getNodeId(), CommandClassSecurity2V1.buildCommandsSupportedGet(getNode().getNodeId()))
                .withExpectedResponseCommand(CommandClassSecurity2V1.SECURITY_2_COMMANDS_SUPPORTED_REPORT)
                .withPriority(TransactionPriority.Immediate).build();
        payload.setRequiresSecurity();
        return payload;
    }

    /**
     * Command classes in this report are only supported using S2 encapsulation
     */
    @ZWaveResponseHandler(id = CommandClassSecurity2V1.SECURITY_2_COMMANDS_SUPPORTED_REPORT, name = "SECURITY_2_COMMANDS_SUPPORTED_REPORT")
    public void handleCommandsSupportedReport(ZWaveCommandClassPayload payload, int endpoint) {
        for (Integer secureClassKey : CommandClassSecurity2V1.parseCommandsSupportedReport(getNode().getNodeId(),
                payload.getPayloadBuffer())) {
            CommandClass commandClass = CommandClass.getCommandClass(secureClassKey);
            if (commandClass == null) {
                logger.debug("NODE {}: Command class 0x{} is not known.", getNode().getNodeId(),
                        String.format("%02X", secureClassKey));
                continue;
            }
            if (commandClass == CommandClass.COMMAND_CLASS_MARK) {
                break;
            }

            getNode().getEndpoint(0).addSecureCommandClass(commandClass);
            if (getNode().getEndpoint(0).getCommandClass(commandClass) == null) {
                ZWaveCommandClass zwaveCommandClass = ZWaveCommandClass.getInstance(secureClassKey, getNode(),
                        getController());
                if (zwaveCommandClass != null) {
                    logger.debug("NODE {}: Adding SECURE command class {}.", getNode().getNodeId(), commandClass);
                    getNode().getEndpoint(0).addCommandClass(zwaveCommandClass);
                }
            }
        }
    }

    @ZWaveResponseHandler(id = CommandClassSecurity2V1.SECURITY_2_TRANSFER_END, name = "SECURITY_2_TRANSFER_END")
    public void handleSecurity2TransferEnd(ZWaveCommandClassPayload payload, int endpoint) {
        if (performingSecureInclusion.get() == false) {
            logger.error("NODE {}: received SECURITY_2_TRANSFER_END but not in secure inclusion mode",
                    getNode().getNodeId());
            return;
        }
        logger.debug("NODE {}: SECURITY_2_INC State=TRANSFER_END_RECEIVED", getNode().getNodeId());
        Map<String, Object> response = CommandClassSecurity2V1.parseTransferEnd(getNode().getNodeId(),
                payload.getPayloadBuffer());

        // key verified must be false / 0
        if ((Boolean) response.get("KEY_VERIFIED")) {
            logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=TRANSFER_END__KEY_VERIFIED_1",
                    getNode().getNodeId());
            continueSecureInclusion.set(false);
            return;
        }

        // key request complete must be true / 1
        if ((Boolean) response.get("KEY_REQUEST_COMPLETE") == false) {
            logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=TRANSFER_END__KEY_REQUEST_COMPLETE_0",
                    getNode().getNodeId());
            continueSecureInclusion.set(false);
            return;
        }

        synchronized (transferEndLock) {
            timestampOfReceivedTransferEnd = System.currentTimeMillis();
            transferEndLock.notifyAll();
        }
    }

    /**
     * Security 2 KEX Fail Command This command is used to advertise an error condition to the other party of am S2
     * bootstrapping process. CC:009F.01.07.11.001
     */
    @ZWaveResponseHandler(id = CommandClassSecurity2V1.KEX_FAIL, name = "KEX_FAIL")
    public void handleSecurity2KexFail(ZWaveCommandClassPayload payload, int endpoint) {
        if (performingSecureInclusion.get() == false) {
            logger.error("NODE {}: received SECURITY_2_KEX_FAIL but not in secure inclusion mode",
                    getNode().getNodeId());
            return;
        }

        int failByte = payload.getPayloadByte(2);
        logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=KEX_FAIL_RECEIVED {} (0x{})", getNode().getNodeId(),
                ZWaveS2FailType.parse(failByte), String.format("%02X", failByte & 0xFF));
        abortSecureInclusion();
    }

    /**
     *
     * @param counterFromMessage
     * @return true if valid, false if a message with this counter was already received
     */
    private boolean validateCounter(Integer counterFromMessage) {
        logger.debug("NODE {}: received message with counter={} duplicateSequenceCounterQueue={}",
                getNode().getNodeId(), counterFromMessage, duplicateSequenceCounterQueue);
        if (duplicateSequenceCounterQueue.contains(counterFromMessage)) {
            logger.debug("NODE {}: dropping duplicate message with counter {}", getNode().getNodeId(),
                    counterFromMessage);
            return false;
        } else {
            duplicateSequenceCounterQueue.add(counterFromMessage);
            return true;
        }
    }

    /**
     * 3.6.4.1 ECDH Key pair generation
     * <p/>
     * Each S2 node has an ECDH key pair used to setup a temporary secure channel for the Network Key exchange. Key pair
     * generation is described in [28].
     */
    public void generateS2TempExchangeKeyInBackground() throws ZWaveCryptoException {
        if (ourTempEcdhKeyPairGenerationInProgress.get()) {
            logger.debug("NODE {}: SECURITY_2_INC ECDH generation already started, ignoring", getNode().getNodeId());
            return;
        }
        BACKGROUND_EXECUTOR_SERVICE.execute(new Runnable() {
            @Override
            public void run() {
                try {
                    synchronized (ourTempEcdhKeyPairGenerationInProgress) {
                        ZWaveSecurity2CommandClass.this.ourTempEcdhKeyPair = getCryptoProvider().generateECDHKeyPair();
                        ourTempEcdhKeyPairGenerationInProgress.notifyAll();
                    }
                } catch (ZWaveCryptoException | RuntimeException e) {
                    logger.error("NODE {}: SECURITY_2_INC State=FAILED, Reason=ECDH_TEMP_GEN_FAIL {}",
                            getNode().getNodeId(), e.getMessage(), e);
                    ZWaveSecurity2CommandClass.this.continueSecureInclusion.set(false);
                }
            }
        });
    }

    /**
     * @param selectedEcdhProfile
     * @return a copy of the bytes of the public key
     */
    public byte[] waitForS2TempKeyToFinishGenerating() {
        synchronized (ourTempEcdhKeyPairGenerationInProgress) {
            while (this.ourTempEcdhKeyPair == null) {
                try {
                    ourTempEcdhKeyPairGenerationInProgress.wait(_10_SECONDS_MILLIS);
                    if (this.ourTempEcdhKeyPair == null) {
                        logger.debug("NODE {}: timed out waiting for S2 tempKey generation", getNode().getNodeId());
                        return new byte[0];
                    }
                } catch (InterruptedException e) {
                    // As recommended by Java Concurrency In Practice, by Brian Gotez
                    Thread.currentThread().interrupt();
                }
            }
        }
        byte[] publicKeyBytes = getCryptoProvider().extractX25519PublicKeyBytes(ourTempEcdhKeyPair);
        // Create a defensive copy as the caller may modify the public key byte arry
        byte[] toReturn = new byte[publicKeyBytes.length];
        System.arraycopy(publicKeyBytes, 0, toReturn, 0, publicKeyBytes.length);
        return toReturn;
    }

    /**
     * Waits until the given command was queued for transmission within the last 20 seconds. A successful wait consumes
     * the queued entry so the next wait for the same command requires a new transmission
     */
    public boolean waitForResponseToQueue(int expectedCommandClassSecurity2V1) {
        long millisToWait = _20_SECONDS_MILLIS;
        long stopAt = System.currentTimeMillis() + millisToWait;
        synchronized (responseQueuedLock) {
            while (true) {
                long now = System.currentTimeMillis();
                Long queuedAt = responseQueuedAt.get(expectedCommandClassSecurity2V1);
                boolean wasResponseQueued = queuedAt != null && now - queuedAt < millisToWait;
                if (wasResponseQueued || now >= stopAt || continueSecureInclusion.get() == false) {
                    if (wasResponseQueued) {
                        responseQueuedAt.remove(expectedCommandClassSecurity2V1);
                    }
                    logger.debug("NODE {}: Returning wasResponseQueued={} for 0x{}", getNode().getNodeId(),
                            wasResponseQueued, String.format("%02X", expectedCommandClassSecurity2V1 & 0xFF));
                    return wasResponseQueued;
                }
                try {
                    responseQueuedLock.wait(stopAt - now);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
        }
    }

    private void abortSecureInclusion() {
        continueSecureInclusion.set(false);
        synchronized (kexDataLock) {
            kexDataLock.notifyAll();
        }
        synchronized (responseQueuedLock) {
            responseQueuedLock.notifyAll();
        }
        synchronized (transferEndLock) {
            transferEndLock.notifyAll();
        }
    }

    public boolean waitToReceiveTransferEnd() {
        long millisToWait = _20_SECONDS_MILLIS;
        long stopAt = System.currentTimeMillis() + millisToWait;
        synchronized (transferEndLock) {
            boolean wasMessageReceived = (System.currentTimeMillis() - timestampOfReceivedTransferEnd) < millisToWait;
            while (wasMessageReceived == false && System.currentTimeMillis() < stopAt
                    && continueSecureInclusion.get()) {
                try {
                    transferEndLock.wait(Math.max(1, stopAt - System.currentTimeMillis()));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
                wasMessageReceived = (System.currentTimeMillis() - timestampOfReceivedTransferEnd) < millisToWait;
            }
            logger.debug("NODE {}: Returning wasTransferEndReceived={}", getNode().getNodeId(), wasMessageReceived);
            return wasMessageReceived;
        }
    }

    /**
     * The node will request one or more security keys from us. But, per the spec, we are free to issue only a subset if
     * we so choose.
     * We will only issue a single key to each node (see class javadoc for details).
     *
     * CC:009F.01.06.11.013 The value of this field MUST be the same set or a subset of the Requested Keys field
     * advertised in the KEX Report by the joining node during initial S2 bootstrapping
     *
     * @param requestedKeysList the list of keys which the node has requested
     * @return
     */
    public List<ZWaveKeyType> buildKeysToSendList(List<ZWaveKeyType> requestedKeysList) {
        // Grant the single most secure S2 key requested that the controller holds (security level 1 is most secure).
        // S0-via-S2 is excluded because S0 key verification requires S0 encapsulation (COMMAND_CLASS_SECURITY).
        Optional<ZWaveKeyType> selectedKey = requestedKeysList.stream()
                .filter(k -> k != ZWaveKeyType.S0 && k != ZWaveKeyType.S2_TEMP)
                .filter(k -> securityNetworkKeys == null || securityNetworkKeys.hasKey(k))
                .min(Comparator.comparingInt(ZWaveKeyType::getSecurityLevel));
        if (selectedKey.isPresent()) {
            this.grantedKeysList = new ArrayList<>(Collections.singletonList(selectedKey.get()));
        } else {
            this.grantedKeysList = new ArrayList<>();
        }
        logger.debug("NODE {}: will send {} out of requested {}", getNode().getNodeId(), grantedKeysList,
                requestedKeysList);
        this.keysThatNeedToBeSent = new ArrayList<>(this.grantedKeysList);
        // return defensive copy
        return new ArrayList<>(this.grantedKeysList);
    }

    public AtomicBoolean shouldContinueSecureInclusion() {
        return continueSecureInclusion;
    }

    public ZWaveProtocolViolationException getProtocolViolationException() {
        return protocolViolationException;
    }

    /**
     * @return the Kex data recevied, or null if the timeout was reached
     */
    public ZWaveKexData waitForKexReportFromNode(TimeUnit unit, long duration) {
        long stopAfter = System.currentTimeMillis() + unit.toMillis(duration);
        synchronized (kexDataLock) {
            while (kexReportDataFromNode == null && System.currentTimeMillis() < stopAfter
                    && continueSecureInclusion.get()) {
                try {
                    kexDataLock.wait(Math.max(1, stopAfter - System.currentTimeMillis()));
                } catch (InterruptedException e) {
                    // As recommended in Java Concurrency in Practice, Brian Goetz
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            // kexReportDataFromNode may be null, which signals to the caller that it was a timeout
            ZWaveKexData kexdata = kexReportDataFromNode;
            kexReportDataFromNode = null;
            return kexdata;
        }
    }

    /**
     * @return the node's ECDH public key bytes received in PUBLIC_KEY_REPORT, or null if the timeout was reached
     */
    public byte[] waitForPublicKeyReportFromNode(TimeUnit unit, long duration) {
        long stopAfter = System.currentTimeMillis() + unit.toMillis(duration);
        synchronized (kexDataLock) {
            while (deviceEcdhPublicKeyBytes == null && System.currentTimeMillis() < stopAfter
                    && continueSecureInclusion.get()) {
                try {
                    kexDataLock.wait(Math.max(1, stopAfter - System.currentTimeMillis()));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            return deviceEcdhPublicKeyBytes;
        }
    }

    public byte[] getDeviceEcdhPublicKeyBytes() {
        // Must return a reference to the real array (as opposed to a defensive copy) so the user can set the 1st two
        // bits in authenticated mode
        return deviceEcdhPublicKeyBytes;
    }

    public void setIsPairing(boolean isPairing) {
        this.performingSecureInclusion.set(isPairing);
    }

    public void computeTemporaryEncryptionKeys(byte[] deviceEcdhPublicKeyBytes) throws ZWaveCryptoException {
        ZWaveCryptoOperations cryptoOps = getCryptoProvider();
        this.deviceEcdhPublicKeyBytes = deviceEcdhPublicKeyBytes;
        byte[] ecdhSharedSecret = cryptoOps.executeDiffieHellmanKeyAgreement(ourTempEcdhKeyPair.getPrivate(),
                deviceEcdhPublicKeyBytes);
        byte[] prk = computePrk(ecdhSharedSecret, cryptoOps.extractX25519PublicKeyBytes(ourTempEcdhKeyPair),
                deviceEcdhPublicKeyBytes);
        deriveTempKeysFromPrk(prk);
    }

    @VisibleForTesting
    byte[] computePrk(byte[] ecdhSharedSecret, byte[] ourPublicKeyBytes, byte[] devicePublicKeyBytes)
            throws ZWaveCryptoException {
        // @formatter:off
        /*
         * 3.6.4.7.1 CKDF-TempExtract
         * The CKDF-TempExtract function is used to extract the key entropy from the non-uniformly distributed ECDH Shared Secret.
         *
         * CKDF-TempExtract(ConstantPRK, ECDH Shared Secret, KeyPub_A, KeyPub_B ) -> PRK
         *
         *  The function’s input is defined by:
         *      o ConstantPRK = 0x33 repeated 16 times
         *      o ECDH Shared Secret is the output of the ECDH key exchange
         *      o Public Keys of Nodes A and B
         *      o PRK = CMAC(ConstantPRK, ECDH Shared Secret | KeyPub_A | KeyPub_B )
         */
        // @formatter:on
        byte[] dataToMac = ArrayUtils.addAll(ecdhSharedSecret, ourPublicKeyBytes);
        dataToMac = ArrayUtils.addAll(dataToMac, devicePublicKeyBytes);
        if (dataToMac.length != 96) {
            logger.error(
                    "NODE {}: SECURITY_2_INC State=FAILED, Reason=ECDH_TEMP_GEN_SIZE_ERR expected 96 bytes, found {}",
                    getNode().getNodeId(), dataToMac.length);
            ZWaveSecurity2CommandClass.this.continueSecureInclusion.set(false);
            throw new ZWaveCryptoException("ECURITY_2_INC State=FAILED, Reason=ECDH_TEMP_GEN_SIZE_ERR");
        }
        SecretKey tempExtractKey = getCryptoProvider()
                .buildAESKeyFromBytes(ZWaveCryptoOperations.CKDF_TEMP_EXTRACT_CONSTANT);
        byte[] prkBytes = ZWaveCryptoOperations.performAesCmac(tempExtractKey, dataToMac);
        return prkBytes;
    }

    @VisibleForTesting
    void deriveTempKeysFromPrk(byte[] prkBytes) throws ZWaveCryptoException {
        // @formatter:off
        /*
         * 3.6.4.7.2 CKDF-TempExpand
         * CC:009F.01.00.11.08D 3.6.4.7.2 Once the PRK has been computed, the temporary Authentication, Encryption and
         * Nonce Keys MUST be derived using the CKDF-TempExpand function [23].
         *
         * CKDF-TempExpand(PRK, ConstantTE) -> {TempKeyCCM, TempPersonalizationString}
         *
         * The function’s input is defined by:
         *      o PRK is calculated in the previous section 3.6.4.7.1
         *      o ConstantTE = 0x88 repeated 15 times
         *
         * Calculations are performed as follows:
         *      o T1 = CMAC(PRK, ConstantTE | 0x01)
         *      o T2 = CMAC(PRK, T1 | ConstantTE | 0x02)
         *      o T3 = CMAC(PRK, T2 | ConstantTE | 0x03)
         *
         * Output is defined as follows:
         *      o TempKeyCCM = T1. Temporary CCM Key, combined Encryption and Authentication Key.
         *      o TempPersonalizationString = T2 | T3 Sigma
         */
        // @formatter:on
        SecretKey prkKey = getCryptoProvider().buildAESKeyFromBytes(prkBytes);
        byte[] constantTePlusCounter = new byte[16];
        Arrays.fill(constantTePlusCounter, (byte) (0x88 & 0xFF));
        // Compute T1
        constantTePlusCounter[15] = 0x01;
        byte[] t1Bytes = ZWaveCryptoOperations.performAesCmac(prkKey, constantTePlusCounter);
        this.tempAesCcmKey = getCryptoProvider().buildAESKeyFromBytes(t1Bytes);

        // TempPersonalizationString
        // Compute T2
        constantTePlusCounter[15] = 0x02;
        byte[] toMac = ArrayUtils.addAll(t1Bytes, constantTePlusCounter);
        byte[] t2Bytes = ZWaveCryptoOperations.performAesCmac(prkKey, toMac);
        // Compute T3
        constantTePlusCounter[15] = 0x03;
        toMac = ArrayUtils.addAll(t2Bytes, constantTePlusCounter);
        byte[] t3Bytes = ZWaveCryptoOperations.performAesCmac(prkKey, toMac);
        // Concatenate them
        this.tempPersonalizationString = ArrayUtils.addAll(t2Bytes, t3Bytes);
    }
}
