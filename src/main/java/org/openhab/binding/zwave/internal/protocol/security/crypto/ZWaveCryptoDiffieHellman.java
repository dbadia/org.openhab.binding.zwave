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

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.XECPrivateKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;

import javax.crypto.KeyAgreement;

import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2ECDHProfile;

/**
 * @author Dave Badia
 */
class ZWaveCryptoDiffieHellman {
    private static final String ALGORITHM = "X25519";
    private static final NamedParameterSpec EC25519_SPEC = new NamedParameterSpec(ALGORITHM);
    private static final String XDC_X509_HEADER = "302a300506032b656e032100";

    /**
     * {@inheritDoc}
     *
     */
    public byte[] executeDiffieHellmanKeyAgreement(PrivateKey ourPrivateKey, byte[] devicePublicKeyBytes,
            SecureRandom entrophySource) throws ZWaveCryptoException {
        try {
            if (!(ourPrivateKey instanceof XECPrivateKey)) {
                throw new ZWaveCryptoException("SECURITY_2_ERR Error during ECDH key agreement, invalid key type "
                        + Arrays.toString(ourPrivateKey.getClass().getInterfaces()));
            }
            PublicKey devicePublicKey = convertBytesToXDHPublicKey(devicePublicKeyBytes);
            // Execute the agreement
            KeyAgreement keyAgreement = KeyAgreement.getInstance(ALGORITHM);
            keyAgreement.init(ourPrivateKey);
            keyAgreement.doPhase(devicePublicKey, true);
            return keyAgreement.generateSecret();
        } catch (GeneralSecurityException e) {
            throw new ZWaveCryptoException("SECURITY_2_ERR Error during ECDH key agreement", e);
        }
    }

    public static PublicKey convertBytesToXDHPublicKey(byte[] bytesParam) throws GeneralSecurityException {
        byte[] keyBytes = bytesParam;

        if (keyBytes.length == 32) {
            // Need to add the ANS.1 X509 Header so we can parse the bytes
            String hex = HexFormat.of().formatHex(keyBytes);
            hex = XDC_X509_HEADER + hex;
            keyBytes = HexFormat.of().parseHex(hex);
        }
        KeyFactory kf1 = KeyFactory.getInstance(ALGORITHM);
        PublicKey pub1 = kf1.generatePublic(new X509EncodedKeySpec(keyBytes));
        return pub1;
    }

    public KeyPair generateECDHKeyPairAccordingToZwaveSpec(SecureRandom entrophySource) throws ZWaveCryptoException {
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("X25519");
            keyPairGenerator.initialize(EC25519_SPEC, entrophySource);
            return keyPairGenerator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new ZWaveCryptoException("SECURITY_2_ERR Error during ECDH key pair generation", e);
        }
    }

    public byte[] extractPublicKeyBytes(KeyPair keyPair) {
        byte[] publicKeyEncoded = keyPair.getPublic().getEncoded();
        int rawPublicKeySize = ZWaveS2ECDHProfile.Curve25519.getPublicKeyLengthInBytes();
        int start = publicKeyEncoded.length - rawPublicKeySize;
        return Arrays.copyOfRange(publicKeyEncoded, start, start + rawPublicKeySize);
    }
}
