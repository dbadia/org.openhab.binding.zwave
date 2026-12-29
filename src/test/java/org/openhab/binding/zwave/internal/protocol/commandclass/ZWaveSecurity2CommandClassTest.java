/**
 * Copyright (c) 2010-2023 Contributors to the openHAB project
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
package org.openhab.binding.zwave.internal.protocol.commandclass;

import static org.junit.jupiter.api.Assertions.*;
import static org.openhab.binding.zwave.internal.protocol.commandclass.impl.CommandClassSecurity2V1.*;

import java.security.SecureRandom;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.openhab.binding.zwave.internal.protocol.ZWaveCommandClassPayload;
import org.openhab.binding.zwave.internal.protocol.ZWaveController;
import org.openhab.binding.zwave.internal.protocol.ZWaveEndpoint;
import org.openhab.binding.zwave.internal.protocol.ZWaveNode;
import org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveCommandClass.CommandClass;
import org.openhab.binding.zwave.internal.protocol.commandclass.impl.CommandClassSecurityV1;
import org.openhab.binding.zwave.internal.protocol.initialization.InitializationTestHelper;
import org.openhab.binding.zwave.internal.protocol.initialization.ZWaveNodeInitStageAdvancer;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveKexData;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveSecurityNetworkKeys;
import org.openhab.binding.zwave.internal.protocol.security.crypto.CryptoInitTestHelper;
import org.openhab.binding.zwave.internal.protocol.security.crypto.ZWaveCryptoException;
import org.openhab.binding.zwave.internal.protocol.security.crypto.ZWaveCryptoOperations;
import org.openhab.binding.zwave.internal.protocol.security.crypto.ZWaveCryptoOperations.NetworkKeyExpansion;
import org.openhab.binding.zwave.internal.protocol.security.crypto.ZWaveCryptoOperationsFactory;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveKeyType;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2ECDHProfile;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2EncapsulationExtensionType;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2FailType;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2KexScheme;
import org.openhab.binding.zwave.internal.protocol.transaction.ZWaveCommandClassTransactionPayload;

public class ZWaveSecurity2CommandClassTest {
    private static final HexFormat HEX = HexFormat.of();

    @Test
    public void testComputePrk() throws Exception {
        String expected = "6713a485315e7960f918714a4ec0541c";
        byte[] ecdhSharedSecret = HEX.parseHex("0000000000000000000000000000000000000000000000000000000000000000");
        byte[] ourPublicKey = HEX.parseHex("1111111111111111111111111111111111111111111111111111111111111111");
        byte[] devicePublicKey = HEX.parseHex("2222222222222222222222222222222222222222222222222222222222222222");
        byte[] actual = buildZWaveSecurity2CommandClass().computePrk(ecdhSharedSecret, ourPublicKey, devicePublicKey);
        assertEquals(16, actual.length);
        assertEquals(expected, HEX.formatHex(actual));
    }

    @Test
    public void testComputeTemporaryEncryptionKeys() throws Exception {
        ZWaveSecurity2CommandClass s2 = buildZWaveSecurity2CommandClass();
        byte[] prk = HEX.parseHex("6713a485315e7960f918714a4ec0541c");
        s2.deriveTempKeysFromPrk(prk);
        assertNotNull(s2.tempAesCcmKey);
        assertEquals("1b040fb9c43fe8cd3f8307e2364e9d05", HEX.formatHex(s2.tempAesCcmKey.getEncoded()));
        assertEquals("b269a7bb020a8fc2cc28ac4c8b8fb6f531a332eb2a494d1fc4ba5cb591ac8b9c",
                HEX.formatHex(s2.tempPersonalizationString));
    }

    @Test
    public void testDeriveNetworkKeys() throws Exception {
        // Vectors from zwave-js deriveNetworkKeys test
        NetworkKeyExpansion ret = ZWaveCryptoOperations
                .deriveNetworkKeys(new SecretKeySpec(HEX.parseHex("6713a485315e7960f918714a4ec0541c"), "AES"));
        assertEquals("ad38204ab4d5d0a8b2c3c78ec4faf331", HEX.formatHex(ret.keyCcm().getEncoded()));
        assertEquals("017070bc421f47fe8c0315bfab605d70", HEX.formatHex(ret.keyMpan().getEncoded()));
        assertEquals("8bece5005a4cdcfa855d597b2590eeb38b35b2e7a90d55ca8c8a2507d4a182ff",
                HEX.formatHex(ret.personalizationString()));
    }

    @Test
    public void testCcmKeyFor() throws Exception {
        ZWaveSecurity2CommandClass s2 = buildZWaveSecurity2CommandClass();
        s2.setNetworkKeys(CryptoInitTestHelper.keys);
        assertThrows(ZWaveCryptoException.class, () -> s2.ccmKeyFor(ZWaveKeyType.S2_TEMP));

        s2.deriveTempKeysFromPrk(HEX.parseHex("6713a485315e7960f918714a4ec0541c"));
        assertEquals("1b040fb9c43fe8cd3f8307e2364e9d05",
                HEX.formatHex(s2.ccmKeyFor(ZWaveKeyType.S2_TEMP).getEncoded()));

        // Permanent keys use the derived KeyCCM, not the network key itself
        SecretKey networkKey = CryptoInitTestHelper.keys.getKey(ZWaveKeyType.S2_AUTHENTICATED);
        byte[] expected = ZWaveCryptoOperations.deriveNetworkKeys(networkKey).keyCcm().getEncoded();
        byte[] actual = s2.ccmKeyFor(ZWaveKeyType.S2_AUTHENTICATED).getEncoded();
        assertArrayEquals(expected, actual);
        assertFalse(java.util.Arrays.equals(networkKey.getEncoded(), actual));
    }

    @Test
    public void testPersonalizationStringFor() throws Exception {
        ZWaveSecurity2CommandClass s2 = buildZWaveSecurity2CommandClass();
        s2.setNetworkKeys(CryptoInitTestHelper.keys);
        assertThrows(ZWaveCryptoException.class, () -> s2.personalizationStringFor(ZWaveKeyType.S2_TEMP));

        s2.deriveTempKeysFromPrk(HEX.parseHex("6713a485315e7960f918714a4ec0541c"));
        assertEquals("b269a7bb020a8fc2cc28ac4c8b8fb6f531a332eb2a494d1fc4ba5cb591ac8b9c",
                HEX.formatHex(s2.personalizationStringFor(ZWaveKeyType.S2_TEMP)));

        byte[] expected = ZWaveCryptoOperations
                .deriveNetworkKeys(CryptoInitTestHelper.keys.getKey(ZWaveKeyType.S2_AUTHENTICATED))
                .personalizationString();
        assertArrayEquals(expected, s2.personalizationStringFor(ZWaveKeyType.S2_AUTHENTICATED));
    }

    @Disabled // "java.lang.SecurityException: Invalid signature file digest for Manifest main attributes" whenever
              // bouncy castle classes are invoked :(
    @Test
    public void testSecureInclusion() throws Exception {
        CryptoInitTestHelper.initCryptoForTesting();
        // Mocks
        byte nodeId = 0x01;
        byte[] payload = { nodeId, 2, (byte) CommandClass.COMMAND_CLASS_SECURITY.getKey(),
                CommandClassSecurityV1.SECURITY_COMMANDS_SUPPORTED_GET, };
        ZWaveNode nodeTx = Mockito.mock(ZWaveNode.class);
        Mockito.when(nodeTx.getNodeId()).thenReturn(0x02);
        ZWaveController controllerTx = Mockito.mock(ZWaveController.class);
        Mockito.when(controllerTx.getOwnNodeId()).thenReturn(0x01);

        ZWaveNode nodeRx = Mockito.mock(ZWaveNode.class);
        Mockito.when(nodeRx.getNodeId()).thenReturn(0x01);
        ZWaveController controllerRx = Mockito.mock(ZWaveController.class);
        Mockito.when(controllerRx.getOwnNodeId()).thenReturn(0x02);
        ArgumentCaptor<ZWaveCommandClassTransactionPayload> argumentRx = ArgumentCaptor
                .forClass(ZWaveCommandClassTransactionPayload.class);
        Mockito.doNothing().when(controllerRx).enqueue(argumentRx.capture());
        Mockito.when(controllerRx.getSecurityKeys()).thenReturn(CryptoInitTestHelper.keys);

        ZWaveEndpoint endpoint = Mockito.mock(ZWaveEndpoint.class);
        ZWaveSecurity2CommandClass security2CC = new ZWaveSecurity2CommandClass(nodeRx, controllerRx, endpoint);

        // Start our test

        ZWaveNodeInitStageAdvancer initStageAdvancer = new ZWaveNodeInitStageAdvancer(nodeRx, controllerRx);
        InitializationTestHelper.invokeDoSecureS2Stages(initStageAdvancer, security2CC);
        // keys.addKey(ZWaveKeyType.S0, TEST_KEY);
        // securityRx.setNetworkKey(TEST_KEY);
        //
        // // Create the transmit node
        // ZWaveSecurityCommandClass securityTx = new ZWaveSecurity0CommandClass(nodeTx, controllerTx, endpoint);
        // securityTx.setNetworkKey(TEST_KEY);
        //
        // // Create the nonce request in the transmit node, and send it to the receive node
        // ZWaveMessagePayloadTransaction nonceGet = securityTx.buildSecurityNonceGet();
        // securityRx.handleSecurityNonceGet(nonceGet, 0);
        //
        // // We should have captured the nonce report
        // assertNotNull(argumentRx.getValue());
        //
        // // Get a nonce from the receiver and pass it to the transmitter
        // securityTx.handleSecurityNonceReport(argumentRx.getValue(), 0);
        // assertTrue(securityTx.isNonceAvailable());
        //
        // // Now encapsulate our message
        // byte[] request = securityTx.getSecurityMessageEncapsulation(payload);
        //
        // byte[] response = securityRx.getSecurityMessageDecapsulation(request);
        //
        // assertTrue(Arrays.equals(payload, response));
    }

    @Test
    public void testBuildKeysToSendListGrantsMostSecureKey() throws Exception {
        ZWaveSecurity2CommandClass s2 = buildZWaveSecurity2CommandClass();
        s2.setNetworkKeys(CryptoInitTestHelper.keys);
        assertEquals(List.of(ZWaveKeyType.S2_ACCESS_CONTROL), s2.buildKeysToSendList(List.of(ZWaveKeyType.S0,
                ZWaveKeyType.S2_UNAUTHENTICATED, ZWaveKeyType.S2_AUTHENTICATED, ZWaveKeyType.S2_ACCESS_CONTROL)));
        assertEquals(List.of(ZWaveKeyType.S2_AUTHENTICATED), s2.buildKeysToSendList(
                List.of(ZWaveKeyType.S0, ZWaveKeyType.S2_UNAUTHENTICATED, ZWaveKeyType.S2_AUTHENTICATED)));
        assertEquals(List.of(ZWaveKeyType.S2_UNAUTHENTICATED),
                s2.buildKeysToSendList(List.of(ZWaveKeyType.S0, ZWaveKeyType.S2_UNAUTHENTICATED)));
    }

    @Test
    public void testBuildKeysToSendListExcludesS0AndMissingKeys() throws Exception {
        ZWaveSecurity2CommandClass s2 = buildZWaveSecurity2CommandClass();
        ZWaveSecurityNetworkKeys partialKeys = new ZWaveSecurityNetworkKeys();
        partialKeys.addKey(ZWaveKeyType.S2_UNAUTHENTICATED,
                CryptoInitTestHelper.keys.getKey(ZWaveKeyType.S2_UNAUTHENTICATED));
        s2.setNetworkKeys(partialKeys);

        assertTrue(partialKeys.hasKey(ZWaveKeyType.S2_UNAUTHENTICATED));
        assertFalse(partialKeys.hasKey(ZWaveKeyType.S2_AUTHENTICATED));

        // S0-only or empty input yields empty list (no exception)
        assertEquals(List.of(), s2.buildKeysToSendList(List.of(ZWaveKeyType.S0)));
        assertEquals(List.of(), s2.buildKeysToSendList(List.of()));

        // Missing stronger key falls back to strongest key the controller holds
        assertEquals(List.of(ZWaveKeyType.S2_UNAUTHENTICATED),
                s2.buildKeysToSendList(List.of(ZWaveKeyType.S2_AUTHENTICATED, ZWaveKeyType.S2_UNAUTHENTICATED)));

        // None of the requested keys are held by the controller
        assertEquals(List.of(),
                s2.buildKeysToSendList(List.of(ZWaveKeyType.S2_ACCESS_CONTROL, ZWaveKeyType.S2_AUTHENTICATED)));

        // Both authenticated classes require CSA when the node requests CSA
        assertTrue(ZWaveKeyType.S2_ACCESS_CONTROL.isRequiredToSupportCsaWhenRequestedByNode());
        assertTrue(ZWaveKeyType.S2_AUTHENTICATED.isRequiredToSupportCsaWhenRequestedByNode());
        assertFalse(ZWaveKeyType.S2_UNAUTHENTICATED.isRequiredToSupportCsaWhenRequestedByNode());
        assertFalse(ZWaveKeyType.S0.isRequiredToSupportCsaWhenRequestedByNode());
    }

    private static final byte[] PRK = HEX.parseHex("6713a485315e7960f918714a4ec0541c");
    private static final byte[] SEI = HEX.parseHex("00112233445566778899aabbccddeeff");
    private static final byte[] REI = HEX.parseHex("ffeeddccbbaa99887766554433221100");
    private static final byte[] PLAINTEXT = HEX.parseHex("9f0c");

    /**
     * Step 27 NETWORK_KEY_VERIFY: the node establishes a new SPAN and encrypts with the key that was just exchanged
     */
    @Test
    public void testDecapsulateNetworkKeyVerifyWithExchangedKey() throws Exception {
        ZWaveSecurity2CommandClass controllerSide = buildZWaveSecurity2CommandClass();
        controllerSide.setNetworkKeys(CryptoInitTestHelper.keys);
        controllerSide.deriveTempKeysFromPrk(PRK);
        controllerSide.setIsPairing(true);
        controllerSide.pairingKeyInUse = ZWaveKeyType.S2_AUTHENTICATED;
        controllerSide.lastREISentToNode = REI.clone();

        ZWaveSecurity2CommandClass deviceSide = buildDeviceSide();
        deviceSide.buildKeysToSendList(List.of(ZWaveKeyType.S2_AUTHENTICATED));
        deviceSide.spanStorage.establish(ZWaveKeyType.S2_AUTHENTICATED, instantiateSpan(ZWaveKeyType.S2_AUTHENTICATED));

        byte[] first = deviceSide.securelyEncapsulateTransaction(PLAINTEXT,
                Collections.singletonMap(ZWaveS2EncapsulationExtensionType.SPAN, SEI));
        assertArrayEquals(PLAINTEXT, controllerSide.decapsulateSecurityMessage(first));
        assertTrue(controllerSide.spanStorage.isEstablishedFor(ZWaveKeyType.S2_AUTHENTICATED));

        // The SPAN is shared, so the next message decrypts without a SPAN extension
        byte[] second = deviceSide.securelyEncapsulateTransaction(PLAINTEXT, Collections.emptyMap());
        assertArrayEquals(PLAINTEXT, controllerSide.decapsulateSecurityMessage(second));
    }

    @Test
    public void testDecapsulateWithTempKeyDuringInclusion() throws Exception {
        ZWaveSecurity2CommandClass controllerSide = buildZWaveSecurity2CommandClass();
        controllerSide.setNetworkKeys(CryptoInitTestHelper.keys);
        controllerSide.deriveTempKeysFromPrk(PRK);
        controllerSide.setIsPairing(true);
        controllerSide.pairingKeyInUse = ZWaveKeyType.S2_AUTHENTICATED;
        controllerSide.lastREISentToNode = REI.clone();

        ZWaveSecurity2CommandClass deviceSide = buildDeviceSide();
        deviceSide.deriveTempKeysFromPrk(PRK);
        deviceSide.spanStorage.establish(ZWaveKeyType.S2_TEMP, instantiateSpan(deviceSide, ZWaveKeyType.S2_TEMP));

        byte[] encapsulated = deviceSide.securelyEncapsulateTransaction(PLAINTEXT,
                Collections.singletonMap(ZWaveS2EncapsulationExtensionType.SPAN, SEI));
        assertArrayEquals(PLAINTEXT, controllerSide.decapsulateSecurityMessage(encapsulated));
        assertTrue(controllerSide.spanStorage.isEstablishedFor(ZWaveKeyType.S2_TEMP));
    }

    @Test
    public void testDecryptionFailureResyncsSpanThenGivesUp() throws Exception {
        CryptoInitTestHelper.initCryptoForTesting();
        ZWaveNode node = Mockito.mock(ZWaveNode.class);
        Mockito.when(node.getNodeId()).thenReturn(0x01);
        ZWaveController controller = Mockito.mock(ZWaveController.class);
        Mockito.when(controller.getOwnNodeId()).thenReturn(0x02);
        Mockito.when(controller.getSecurityKeys()).thenReturn(CryptoInitTestHelper.keys);
        ZWaveSecurity2CommandClass controllerSide = new ZWaveSecurity2CommandClass(node, controller,
                Mockito.mock(ZWaveEndpoint.class));
        controllerSide.setNetworkKeys(CryptoInitTestHelper.keys);
        controllerSide.deriveTempKeysFromPrk(PRK);
        controllerSide.setIsPairing(true);
        controllerSide.lastREISentToNode = REI.clone();

        // The node derived a different temporary key, so none of its messages can be decrypted
        ZWaveSecurity2CommandClass deviceSide = buildDeviceSide();
        deviceSide.deriveTempKeysFromPrk(HEX.parseHex("00000000000000000000000000000000"));
        deviceSide.spanStorage.establish(ZWaveKeyType.S2_TEMP, instantiateSpan(deviceSide, ZWaveKeyType.S2_TEMP));

        byte[] previousRei = controllerSide.lastREISentToNode;
        for (int i = 1; i <= 3; i++) {
            byte[] encapsulated = deviceSide.securelyEncapsulateTransaction(PLAINTEXT,
                    Collections.singletonMap(ZWaveS2EncapsulationExtensionType.SPAN, SEI));
            assertNull(controllerSide.decapsulateSecurityMessage(encapsulated));
            // CC:009F.01.00.11.01D a NONCE_REPORT with SOS and a new REI is sent to resync the SPAN
            Mockito.verify(controller, Mockito.times(i)).enqueueNonce(Mockito.any());
            assertNotNull(controllerSide.lastREISentToNode);
            assertFalse(java.util.Arrays.equals(previousRei, controllerSide.lastREISentToNode));
            previousRei = controllerSide.lastREISentToNode;
            assertFalse(controllerSide.spanStorage.isEstablished());
            assertTrue(controllerSide.continueSecureInclusion.get());
        }

        // Give up after the maximum number of resyncs
        byte[] finalEncapsulated = deviceSide.securelyEncapsulateTransaction(PLAINTEXT,
                Collections.singletonMap(ZWaveS2EncapsulationExtensionType.SPAN, SEI));
        assertNull(controllerSide.decapsulateSecurityMessage(finalEncapsulated));
        Mockito.verify(controller, Mockito.times(3)).enqueueNonce(Mockito.any());
        assertFalse(controllerSide.continueSecureInclusion.get());
    }

    /**
     * Steps 3, 5, 16 and 18: the KEX_REPORT echo is sent encrypted with the temporary key after the advancer consumed
     * the KEX_REPORT, and the node can decrypt it
     */
    @Test
    public void testKexSetEchoIsAnsweredWithEncryptedKexReportEcho() throws Exception {
        CryptoInitTestHelper.initCryptoForTesting();
        ZWaveNode node = Mockito.mock(ZWaveNode.class);
        Mockito.when(node.getNodeId()).thenReturn(0x01);
        ZWaveController controller = Mockito.mock(ZWaveController.class);
        Mockito.when(controller.getOwnNodeId()).thenReturn(0x02);
        ZWaveSecurity2CommandClass controllerSide = new ZWaveSecurity2CommandClass(node, controller,
                Mockito.mock(ZWaveEndpoint.class));
        controllerSide.setNetworkKeys(CryptoInitTestHelper.keys);
        controllerSide.deriveTempKeysFromPrk(PRK);
        controllerSide.setIsPairing(true);
        controllerSide.lastREISentToNode = REI.clone();

        ZWaveSecurity2CommandClass deviceSide = buildDeviceSide();
        deviceSide.deriveTempKeysFromPrk(PRK);
        deviceSide.spanStorage.establish(ZWaveKeyType.S2_TEMP, instantiateSpan(deviceSide, ZWaveKeyType.S2_TEMP));

        // Step 3: KEX_REPORT requesting S2 Unauthenticated and S2 Authenticated
        controllerSide.handleSecurity2KexReport(new ZWaveCommandClassPayload(HEX.parseHex("9f0500020103")), 0);
        assertNotNull(controllerSide.waitForKexReportFromNode(TimeUnit.SECONDS, 1));

        // Step 5: KEX_SET granting S2 Unauthenticated
        controllerSide.buildKexSetMessageForInitialKeyExchange(new ZWaveKexData(false, ZWaveS2KexScheme._1,
                ZWaveS2ECDHProfile.Curve25519, List.of(ZWaveKeyType.S2_UNAUTHENTICATED)));

        // Step 16: encrypted KEX_SET echo with a new SPAN
        byte[] kexSetEcho = deviceSide.securelyEncapsulateTransaction(HEX.parseHex("9f0601020101"),
                Collections.singletonMap(ZWaveS2EncapsulationExtensionType.SPAN, SEI));
        byte[] decrypted = controllerSide.decapsulateSecurityMessage(kexSetEcho);
        controllerSide.handleKexSet(new ZWaveCommandClassPayload(decrypted), 0);

        // Step 18: KEX_REPORT echo is encrypted with the temporary key
        ArgumentCaptor<ZWaveCommandClassTransactionPayload> sent = ArgumentCaptor
                .forClass(ZWaveCommandClassTransactionPayload.class);
        Mockito.verify(controller).enqueueNonce(sent.capture());
        byte[] kexReportEcho = sent.getValue().getPayloadBuffer();
        assertEquals(SECURITY_2_MESSAGE_ENCAPSULATION, kexReportEcho[1]);
        assertArrayEquals(HEX.parseHex("9f0501020103"), deviceSide.decapsulateSecurityMessage(kexReportEcho));
        assertTrue(controllerSide.waitForResponseToQueue(KEX_REPORT));
        assertTrue(controllerSide.continueSecureInclusion.get());
    }

    /**
     * Step 29: TRANSFER_END needs the temporary key, if there is no SPAN for it a NONCE_GET is sent first
     */
    @Test
    public void testTransferEndWithoutSpanSendsNonceGet() throws Exception {
        CryptoInitTestHelper.initCryptoForTesting();
        ZWaveNode node = Mockito.mock(ZWaveNode.class);
        Mockito.when(node.getNodeId()).thenReturn(0x01);
        ZWaveController controller = Mockito.mock(ZWaveController.class);
        Mockito.when(controller.getOwnNodeId()).thenReturn(0x02);
        ZWaveSecurity2CommandClass s2 = new ZWaveSecurity2CommandClass(node, controller,
                Mockito.mock(ZWaveEndpoint.class));
        s2.setNetworkKeys(CryptoInitTestHelper.keys);
        s2.deriveTempKeysFromPrk(PRK);
        s2.setIsPairing(true);

        s2.handleSecurity2NetworkKeyVerify(new ZWaveCommandClassPayload(HEX.parseHex("9f0b")), 0);
        ArgumentCaptor<ZWaveCommandClassTransactionPayload> sent = ArgumentCaptor
                .forClass(ZWaveCommandClassTransactionPayload.class);
        Mockito.verify(controller).enqueueNonce(sent.capture());
        assertNonceGet(sent.getValue().getPayloadBuffer());
    }

    /**
     * A KEX_FAIL is sent without encapsulation and must stop the bootstrapping waits
     */
    @Test
    public void testKexFailIsExemptAndAbortsWait() throws Exception {
        assertFalse(ZWaveSecurity2CommandClass.doesCommandRequireSecurityEncapsulation(KEX_FAIL));
        assertFalse(
                ZWaveSecurity2CommandClass.doesCommandRequireSecurityEncapsulation(SECURITY_2_MESSAGE_ENCAPSULATION));
        ZWaveSecurity2CommandClass s2 = buildDeviceSide();
        s2.setIsPairing(true);
        s2.handleSecurity2KexFail(new ZWaveCommandClassPayload(HEX.parseHex("9f0707")), 0);
        assertFalse(s2.continueSecureInclusion.get());
        long start = System.currentTimeMillis();
        assertFalse(s2.waitForResponseToQueue(KEX_REPORT));
        assertTrue(System.currentTimeMillis() - start < 1000);
    }

    /**
     * After inclusion the transaction manager sends a NONCE_GET, the NONCE_REPORT establishes the SPAN and the next
     * encapsulated message carries the SPAN extension so the node can decrypt it
     */
    @Test
    public void testSolicitedNonceReportEstablishesSpanForNextTransaction() throws Exception {
        CryptoInitTestHelper.initCryptoForTesting();
        ZWaveNode node = Mockito.mock(ZWaveNode.class);
        Mockito.when(node.getNodeId()).thenReturn(0x01);
        ZWaveController controller = Mockito.mock(ZWaveController.class);
        Mockito.when(controller.getOwnNodeId()).thenReturn(0x02);
        ZWaveSecurity2CommandClass controllerSide = new ZWaveSecurity2CommandClass(node, controller,
                Mockito.mock(ZWaveEndpoint.class));
        controllerSide.setNetworkKeys(CryptoInitTestHelper.keys);
        controllerSide.buildKeysToSendList(List.of(ZWaveKeyType.S2_AUTHENTICATED));

        ZWaveSecurity2CommandClass deviceSide = buildDeviceSide();
        deviceSide.buildKeysToSendList(List.of(ZWaveKeyType.S2_AUTHENTICATED));
        deviceSide.lastREISentToNode = REI.clone();

        assertFalse(controllerSide.isNonceAvailable());
        assertNonceGet(controllerSide.buildSecurityNonceGet().getPayloadBuffer());
        controllerSide.handleNonceReport(new ZWaveCommandClassPayload(HEX.parseHex("9f020501" + HEX.formatHex(REI))),
                0);
        assertTrue(controllerSide.isNonceAvailable());
        // The transaction manager sends the original transaction, nothing is resent from the handler
        Mockito.verify(controller, Mockito.never()).enqueue(Mockito.any());
        Mockito.verify(controller, Mockito.never()).enqueueNonce(Mockito.any());

        assertArrayEquals(PLAINTEXT,
                deviceSide.decapsulateSecurityMessage(controllerSide.securelyEncapsulateTransaction(PLAINTEXT)));
        assertArrayEquals(PLAINTEXT,
                deviceSide.decapsulateSecurityMessage(controllerSide.securelyEncapsulateTransaction(PLAINTEXT)));
    }

    /**
     * Step 20 NETWORK_KEY_GET from NODE 6: 9F 09 01 requests S2 Unauthenticated
     */
    @Test
    public void testNetworkKeyGetIsAnswered() throws Exception {
        assertEquals(List.of(ZWaveKeyType.S2_UNAUTHENTICATED),
                parseNetworkKeyGet(6, HEX.parseHex("9f0901")).get("REQUESTED_KEYS"));

        CryptoInitTestHelper.initCryptoForTesting();
        ZWaveNode node = Mockito.mock(ZWaveNode.class);
        Mockito.when(node.getNodeId()).thenReturn(0x06);
        ZWaveController controller = Mockito.mock(ZWaveController.class);
        Mockito.when(controller.getOwnNodeId()).thenReturn(0x01);
        ZWaveSecurity2CommandClass s2 = new ZWaveSecurity2CommandClass(node, controller,
                Mockito.mock(ZWaveEndpoint.class));
        s2.setNetworkKeys(CryptoInitTestHelper.keys);
        s2.deriveTempKeysFromPrk(PRK);
        s2.setIsPairing(true);
        s2.buildKeysToSendList(List.of(ZWaveKeyType.S2_UNAUTHENTICATED));

        // No SPAN for the temporary key, so a NONCE_GET is sent before the NETWORK_KEY_REPORT
        s2.handleKeyGet(new ZWaveCommandClassPayload(HEX.parseHex("9f0901")), 0);
        ArgumentCaptor<ZWaveCommandClassTransactionPayload> sent = ArgumentCaptor
                .forClass(ZWaveCommandClassTransactionPayload.class);
        Mockito.verify(controller).enqueueNonce(sent.capture());
        assertNonceGet(sent.getValue().getPayloadBuffer());
        assertTrue(s2.continueSecureInclusion.get());

        // A key which wasn't granted aborts the inclusion
        s2.handleKeyGet(new ZWaveCommandClassPayload(HEX.parseHex("9f0902")), 0);
        assertFalse(s2.continueSecureInclusion.get());
    }

    @Test
    public void testCommandsSupportedReport() {
        assertArrayEquals(HEX.parseHex("9f0d"), buildCommandsSupportedGet(8));
        // Extended command class F1 00 is skipped
        assertEquals(List.of(0x72, 0x86, 0x5e), parseCommandsSupportedReport(8, HEX.parseHex("9f0e7286f1005e")));
    }

    @Test
    public void testCompleteSecureInclusionDiscardsTempKeys() throws Exception {
        ZWaveSecurity2CommandClass s2 = buildZWaveSecurity2CommandClass();
        s2.setNetworkKeys(CryptoInitTestHelper.keys);
        s2.deriveTempKeysFromPrk(PRK);
        s2.setIsPairing(true);
        s2.buildKeysToSendList(List.of(ZWaveKeyType.S2_AUTHENTICATED));
        s2.pairingKeyInUse = ZWaveKeyType.S2_AUTHENTICATED;
        assertEquals(List.of(ZWaveKeyType.S2_TEMP, ZWaveKeyType.S2_AUTHENTICATED), s2.candidateKeysForNewSpan());
        s2.spanStorage.establish(ZWaveKeyType.S2_TEMP, new SecureRandom());
        assertTrue(s2.isNonceAvailable());

        s2.completeSecureInclusion();
        assertNull(s2.tempAesCcmKey);
        assertNull(s2.tempPersonalizationString);
        assertFalse(s2.spanStorage.isEstablished());
        // Permanent key is now used for outbound messages, so a new SPAN must be negotiated
        assertFalse(s2.isNonceAvailable());
        assertEquals(List.of(ZWaveKeyType.S2_AUTHENTICATED), s2.candidateKeysForNewSpan());
        assertThrows(ZWaveCryptoException.class, () -> s2.ccmKeyFor(ZWaveKeyType.S2_TEMP));
    }

    @Test
    public void testDecapsulateDropsDuplicateSequenceNumber() throws Exception {
        ZWaveSecurity2CommandClass controllerSide = buildZWaveSecurity2CommandClass();
        controllerSide.setNetworkKeys(CryptoInitTestHelper.keys);
        controllerSide.setIsPairing(true);
        controllerSide.pairingKeyInUse = ZWaveKeyType.S2_AUTHENTICATED;
        controllerSide.lastREISentToNode = REI.clone();

        ZWaveSecurity2CommandClass deviceSide = buildDeviceSide();
        deviceSide.buildKeysToSendList(List.of(ZWaveKeyType.S2_AUTHENTICATED));
        deviceSide.spanStorage.establish(ZWaveKeyType.S2_AUTHENTICATED, instantiateSpan(ZWaveKeyType.S2_AUTHENTICATED));

        byte[] first = deviceSide.securelyEncapsulateTransaction(PLAINTEXT,
                Collections.singletonMap(ZWaveS2EncapsulationExtensionType.SPAN, SEI));
        assertArrayEquals(PLAINTEXT, controllerSide.decapsulateSecurityMessage(first));
        // Duplicate sequence number is dropped without disturbing the established SPAN
        assertNull(controllerSide.decapsulateSecurityMessage(first));
        assertTrue(controllerSide.spanStorage.isEstablishedFor(ZWaveKeyType.S2_AUTHENTICATED));

        byte[] second = deviceSide.securelyEncapsulateTransaction(PLAINTEXT, Collections.emptyMap());
        assertArrayEquals(PLAINTEXT, controllerSide.decapsulateSecurityMessage(second));
    }

    @Test
    public void testValidateKexReportCsaBitRequiresAuthenticatedKey() throws Exception {
        // CSA=1 (flags=0x02), KEX Scheme 1 (0x02), Curve25519 (0x01), Requested Keys = S2 Unauthenticated + S0 (0x81)
        ZWaveSecurity2CommandClass rejected = buildZWaveSecurity2CommandClass();
        rejected.setIsPairing(true);
        rejected.handleSecurity2KexReport(new ZWaveCommandClassPayload(HEX.parseHex("9f0502020181")), 0);
        assertFalse(rejected.continueSecureInclusion.get());
        assertNotNull(rejected.getProtocolViolationException());
        assertEquals(Optional.of(ZWaveS2FailType.KEX_FAIL_KEX_KEY),
                rejected.getProtocolViolationException().getFailType());

        // CSA=1 with S2 Authenticated (0x02) is allowed
        ZWaveSecurity2CommandClass acceptedAuth = buildZWaveSecurity2CommandClass();
        acceptedAuth.setIsPairing(true);
        acceptedAuth.handleSecurity2KexReport(new ZWaveCommandClassPayload(HEX.parseHex("9f0502020102")), 0);
        assertTrue(acceptedAuth.continueSecureInclusion.get());
        assertNull(acceptedAuth.getProtocolViolationException());
        assertNotNull(acceptedAuth.waitForKexReportFromNode(TimeUnit.SECONDS, 1));

        // CSA=1 with S2 Access Control (0x04) is allowed
        ZWaveSecurity2CommandClass acceptedAccess = buildZWaveSecurity2CommandClass();
        acceptedAccess.setIsPairing(true);
        acceptedAccess.handleSecurity2KexReport(new ZWaveCommandClassPayload(HEX.parseHex("9f0502020104")), 0);
        assertTrue(acceptedAccess.continueSecureInclusion.get());
        assertNull(acceptedAccess.getProtocolViolationException());
        assertNotNull(acceptedAccess.waitForKexReportFromNode(TimeUnit.SECONDS, 1));
    }

    @Test
    public void testBuildKexGetDoesNotWaitForDataAndWaitTimesOut() {
        ZWaveSecurity2CommandClass s2 = buildZWaveSecurity2CommandClass();
        ZWaveCommandClassTransactionPayload kexGet = (ZWaveCommandClassTransactionPayload) s2.buildKexGetMessage();
        assertNull(kexGet.getExpectedResponseCommandClass());
        assertNull(s2.waitForKexReportFromNode(TimeUnit.MILLISECONDS, 50));
    }

    @Test
    public void testBuildKexSetDoesNotWaitForDataAndWaitForPublicKeyReport() {
        ZWaveSecurity2CommandClass s2 = buildZWaveSecurity2CommandClass();
        s2.setIsPairing(true);
        s2.buildKeysToSendList(List.of(ZWaveKeyType.S2_AUTHENTICATED));
        ZWaveKexData kexSetData = new ZWaveKexData(false, ZWaveS2KexScheme._1, ZWaveS2ECDHProfile.Curve25519,
                List.of(ZWaveKeyType.S2_AUTHENTICATED));
        ZWaveCommandClassTransactionPayload kexSet = (ZWaveCommandClassTransactionPayload) s2
                .buildKexSetMessageForInitialKeyExchange(kexSetData);
        assertNull(kexSet.getExpectedResponseCommandClass());
        assertNull(s2.waitForPublicKeyReportFromNode(TimeUnit.MILLISECONDS, 50));

        byte[] payload = new byte[35];
        payload[0] = (byte) CommandClass.COMMAND_CLASS_SECURITY_2.getKey();
        payload[1] = PUBLIC_KEY_REPORT;
        payload[2] = 0x00; // includingNode=false
        // DSK bytes 0..1 obfuscated as 0x00, remaining 30 bytes non-zero
        for (int i = 5; i < payload.length; i++) {
            payload[i] = (byte) i;
        }
        s2.handlePublicKeyReport(new ZWaveCommandClassPayload(payload), 0);
        byte[] received = s2.waitForPublicKeyReportFromNode(TimeUnit.SECONDS, 1);
        assertNotNull(received);
        assertEquals(32, received.length);
        assertEquals(0, received[0]);
        assertEquals(0, received[1]);
        assertEquals(5, received[2]);
    }

    /**
     * CC:009F.01.01.11.001 NONCE_GET carries a sequence number
     */
    private static void assertNonceGet(byte[] payload) {
        assertEquals(3, payload.length);
        assertArrayEquals(HEX.parseHex("9f01"), java.util.Arrays.copyOf(payload, 2));
    }

    private static SecureRandom instantiateSpan(ZWaveKeyType keyType) throws Exception {
        return ZWaveCryptoOperationsFactory.getCryptoProvider().instantiateSpan(SEI, REI, ZWaveCryptoOperations
                .deriveNetworkKeys(CryptoInitTestHelper.keys.getKey(keyType)).personalizationString());
    }

    private static SecureRandom instantiateSpan(ZWaveSecurity2CommandClass s2, ZWaveKeyType keyType) throws Exception {
        return ZWaveCryptoOperationsFactory.getCryptoProvider().instantiateSpan(SEI, REI,
                s2.personalizationStringFor(keyType));
    }

    /**
     * Node and controller IDs are swapped relative to {@link #buildZWaveSecurity2CommandClass()} so the AAD matches
     */
    private static ZWaveSecurity2CommandClass buildDeviceSide() {
        ZWaveNode node = Mockito.mock(ZWaveNode.class);
        Mockito.when(node.getNodeId()).thenReturn(0x02);
        ZWaveController controller = Mockito.mock(ZWaveController.class);
        Mockito.when(controller.getOwnNodeId()).thenReturn(0x01);
        Mockito.when(controller.getSecurityKeys()).thenReturn(CryptoInitTestHelper.keys);
        ZWaveSecurity2CommandClass s2 = new ZWaveSecurity2CommandClass(node, controller,
                Mockito.mock(ZWaveEndpoint.class));
        s2.setNetworkKeys(CryptoInitTestHelper.keys);
        return s2;
    }

    private static ZWaveSecurity2CommandClass buildZWaveSecurity2CommandClass() {
        CryptoInitTestHelper.initCryptoForTesting();
        // Mocks
        byte nodeId = 0x01;
        byte[] payload = { nodeId, 2, (byte) CommandClass.COMMAND_CLASS_SECURITY.getKey(),
                CommandClassSecurityV1.SECURITY_COMMANDS_SUPPORTED_GET, };
        ZWaveNode nodeTx = Mockito.mock(ZWaveNode.class);
        Mockito.when(nodeTx.getNodeId()).thenReturn(0x02);
        ZWaveController controllerTx = Mockito.mock(ZWaveController.class);
        Mockito.when(controllerTx.getOwnNodeId()).thenReturn(0x01);

        ZWaveNode nodeRx = Mockito.mock(ZWaveNode.class);
        Mockito.when(nodeRx.getNodeId()).thenReturn(0x01);
        ZWaveController controllerRx = Mockito.mock(ZWaveController.class);
        Mockito.when(controllerRx.getOwnNodeId()).thenReturn(0x02);
        ArgumentCaptor<ZWaveCommandClassTransactionPayload> argumentRx = ArgumentCaptor
                .forClass(ZWaveCommandClassTransactionPayload.class);
        Mockito.doNothing().when(controllerRx).enqueue(argumentRx.capture());
        Mockito.when(controllerRx.getSecurityKeys()).thenReturn(CryptoInitTestHelper.keys);

        ZWaveEndpoint endpoint = Mockito.mock(ZWaveEndpoint.class);
        ZWaveSecurity2CommandClass security2CC = new ZWaveSecurity2CommandClass(nodeRx, controllerRx, endpoint);
        return security2CC;
    }
}
