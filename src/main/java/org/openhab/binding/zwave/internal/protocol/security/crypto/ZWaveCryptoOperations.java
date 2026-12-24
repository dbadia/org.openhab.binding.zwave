package org.openhab.binding.zwave.internal.protocol.security.crypto;

import static org.openhab.binding.zwave.internal.protocol.SerialMessage.bb2hex;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.interfaces.XECPrivateKey;
import java.util.Arrays;
import java.util.BitSet;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.apache.commons.lang3.ArrayUtils;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.openhab.binding.zwave.internal.protocol.security.ZWaveSecurityNetworkKeys;
import org.openhab.binding.zwave.internal.protocol.security.crypto.interfaces.ZWaveCryptoAesAeadCcm;
import org.openhab.binding.zwave.internal.protocol.security.crypto.interfaces.ZWaveCryptoAesCtrDrbg;
import org.openhab.binding.zwave.internal.protocol.security.crypto.interfaces.ZWaveCryptoDiffieHellman;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveKeyType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.common.annotations.VisibleForTesting;

/**
 * The cryptographic requirements for S2 are significantly more complex than S0, especially during the initial
 * handshake. This class provides a simple interface to CommandClassSecurity2V1 for the execution of those cryptographic
 * operations.
 * <p/>
 * Given that, as of this writing, OpenHAB supports JRE 8, some cryptographic operations are not available by default.
 * Therefore, the advanced crypto operations require different cryptographic libraries to provides the necessary
 * functionality. That abstraction is also hidden from this class as it only interfaces with a
 * {@link ZWaveCryptoProvider}
 *
 *
 * @author Dave Badia
 *
 */
public class ZWaveCryptoOperations {
    private static final Logger logger = LoggerFactory.getLogger(ZWaveCryptoOperations.class);

    public static final byte RNG_ENTROPY_BYTE_LENGTH = 32;
    public static final int NETWORK_SECURITY_AES_KEY_SIZE_IN_BITS = 128;

    /*
     * ConstNonce = 0x26 repeated 16 times
     */
    public static final byte[] CONST_NONCE_CONSTANT = new byte[16];

    /*
     * ConstEntropyInput = 0x88 repeated 15 times
     */
    public static final byte[] CONST_ENTROPHY_INPUT_CONSTANT = new byte[15];

    public static final byte[] CKDF_TEMP_EXTRACT_CONSTANT = new byte[16];

    /*
     * ConstantNK = 0x55 repeated 15 times
     */
    public static final byte[] CKDF_NETWORK_KEY_EXPAND_CONSTANT = new byte[15];
    // per CC:009F.01.00.11.016
    private static final byte[] NONCE_NONE = new byte[0];

    /**
     * The keys used for secure message exchange after secure inclusion
     */
    private final ZWaveSecurityNetworkKeys networkSecurityKeys;

    private final ZWaveCryptoAesAeadCcm aeadCcmProvider;

    private final ZWaveCryptoAesCtrDrbg ctrDrbgProvider;

    private final ZWaveCryptoDiffieHellman diffieHellmanProvider;

    /**
     * CC:009F.01.00.11.015 The PRNG MUST be used for:
     * <ul>
     * <li>Generating new network keys when provisioning a new network.</li>
     * <li>Generating Nonce contributions for synchronizing the SPAN with peer nodes.</li>
     */
    private final SecureRandom prng;

    static {
        byte aByte = 0x33 & 0xFF;
        Arrays.fill(CKDF_TEMP_EXTRACT_CONSTANT, aByte);

        aByte = 0x26 & 0xFF;
        Arrays.fill(CONST_NONCE_CONSTANT, aByte);

        aByte = (byte) (0x88 & 0xFF);
        Arrays.fill(CONST_ENTROPHY_INPUT_CONSTANT, aByte);

        aByte = 0x55 & 0xFF;
        Arrays.fill(CKDF_NETWORK_KEY_EXPAND_CONSTANT, aByte);
    }

    protected ZWaveCryptoOperations(ZWaveSecurityNetworkKeys networkSecurityKeys, ZWaveCryptoAesAeadCcm aeadCcmProvider,
            ZWaveCryptoAesCtrDrbg ctrDrbgProvider, ZWaveCryptoDiffieHellman diffieHellmanProvider, SecureRandom prng) {
        super();
        this.networkSecurityKeys = networkSecurityKeys;
        this.aeadCcmProvider = aeadCcmProvider;
        this.ctrDrbgProvider = ctrDrbgProvider;
        this.diffieHellmanProvider = diffieHellmanProvider;
        this.prng = prng;
    }

    public byte[] executeDiffieHellmanKeyAgreement(PrivateKey privateKey, byte[] deviceEcdhPublicKeyBytes)
            throws ZWaveCryptoException {
        if (!(privateKey instanceof XECPrivateKey)) {
            throw new ZWaveCryptoException("SECURITY_2_ERR Error during ECDH key agreement, invalid key type "
                    + Arrays.toString(privateKey.getClass().getInterfaces()));
        }
        return diffieHellmanProvider.executeDiffieHellmanKeyAgreement(privateKey, deviceEcdhPublicKeyBytes, prng);
    }

    public byte[] extractX25519PublicKeyBytes(KeyPair keyPair) {
        return diffieHellmanProvider.extractPublicKeyBytes(keyPair);
    }

    /**
     * CC:009F.01.00.11.09D The EDCH private key MUST be created from 32 random bytes, which are generated using the
     * PRNG function (3.6.4.6).
     */
    public KeyPair generateECDHKeyPair() throws ZWaveCryptoException {
        return diffieHellmanProvider.generateECDHKeyPairAccordingToZwaveSpec(prng);
    }

    public SecretKey buildAESKeyFromBytes(byte[] keyBytes) {
        return new SecretKeySpec(keyBytes, 0, keyBytes.length, "AES");
    }

    public void fillFromPrng(byte[] bytes) {
        prng.nextBytes(bytes);
    }

    public byte[] decryptWithAesCcm(byte[] cipherBytes, ZWaveKeyType keyType, byte[] nonce,
            byte[] additionalAuthenticationData) throws ZWaveCryptoException {
        SecretKey key = deriveNetworkKeys(networkSecurityKeys.getKey(keyType)).keyCcm();
        return cryptWithAesCcm(false, cipherBytes, key, keyType.toString(), nonce, additionalAuthenticationData);
    }

    public byte[] decryptWithAesCcm(byte[] cipherBytes, SecretKey key, byte[] nonce,
            byte[] additionalAuthenticationData) throws ZWaveCryptoException {
        return cryptWithAesCcm(false, cipherBytes, key, "Temp AES CCM", nonce, additionalAuthenticationData);
    }

    public byte[] encryptWithAesCcm(byte[] plaintextBytes, ZWaveKeyType keyType, byte[] nonce,
            byte[] additionalAuthenticationData) throws ZWaveCryptoException {
        SecretKey key = deriveNetworkKeys(networkSecurityKeys.getKey(keyType)).keyCcm();
        return cryptWithAesCcm(true, plaintextBytes, key, keyType.toString(), nonce, additionalAuthenticationData);
    }

    public byte[] encryptWithAesCcm(byte[] plaintextBytes, SecretKey key, byte[] nonce,
            byte[] additionalAuthenticationData) throws ZWaveCryptoException {
        return cryptWithAesCcm(true, plaintextBytes, key, "Temp AES CCM", nonce, additionalAuthenticationData);
    }

    public int computeAesCcmOutputSize(int plaintextLength, byte[] nonce, byte[] additionalAuthenticationData) {
        return aeadCcmProvider.computeAesCcmOutputSize(plaintextLength, nonce, additionalAuthenticationData);
    }

    /**
     * Invoked by the public encryptWithAesCcm methods
     *
     * @param keyDescription A textual description of the key in use for debug logging
     * @return the ciphertext
     * @throws ZWaveCryptoException
     */
    private byte[] cryptWithAesCcm(boolean encrypt, byte[] inputBytes, SecretKey key, String keyDescription,
            byte[] nonce, byte[] additionalAuthenticationData) throws ZWaveCryptoException {
        byte[] keyBytes = key.getEncoded();
        if (encrypt) {
            // TODO: log remove keyBytes from the log statement
            logger.debug("encryptWithAesCcm with {} plaintextBytes={} key={} nonce={} aad={}", keyDescription,
                    bb2hex(inputBytes), bb2hex(keyBytes), bb2hex(nonce), bb2hex(additionalAuthenticationData));
        } else {
            // TODO: log remove keyBytes from the log statement
            logger.debug("encryptWithAesCcm with {} ciphertextBytes={} key={} nonce={} aad={}", keyDescription,
                    bb2hex(inputBytes), bb2hex(keyBytes), bb2hex(nonce), bb2hex(additionalAuthenticationData));
        }
        return aeadCcmProvider.performAesCcmCrypt(encrypt, inputBytes, keyBytes, nonce, additionalAuthenticationData);
    }

    /**
     * 3.6.4.9.1 SPAN Instantiation
     *
     * @param personalizationString TempPersonalizationString during inclusion, otherwise the PersonalizationString
     *            derived from the permanent network key (see {@link #deriveNetworkKeys(SecretKey)})
     */
    public SecureRandom instantiateSpan(byte[] senderEntrophyInput, byte[] receiverEntrophyInput,
            byte[] personalizationString) throws ZWaveCryptoException {
        // 3.6.4.9.1 SPAN Instantiation
        // Mix the 32 bytes EI into MEI, using CKDF-MEI-Extract and CKDF-MEI-Expand functions
        // CC:009F.01.00.11.00F The CTR_DRBG MUST be instantiated using the following profile

        // @formatter:off
        /*
         * 3.6.4.9.1.1.1 CKDF-MEI-Extract
         * CKDF-MEI-Extract(ConstNonce, SenderEI | ReceiverEI) -> NoncePRK
         *  The Input is defined by:
         *      o ConstNonce = 0x26 repeated 16 times
         *  The Output is obtained by:
         *      o NoncePRK = CMAC(ConstNonce, SenderEI | ReceiverEI)
         */
        // @formatter:on
        SecretKey constNonceKey = buildAESKeyFromBytes(CONST_NONCE_CONSTANT);
        byte[] noncePrk = performAesCmac(constNonceKey, senderEntrophyInput, receiverEntrophyInput);
        SecretKey noncePrkKey = buildAESKeyFromBytes(noncePrk);
        byte[] mei = computeMei(noncePrkKey);
        return ctrDrbgProvider.buildAesCounterModeDeterministicRandomNumberGenerator(mei, personalizationString, false);
    }

    public record NetworkKeyExpansion(SecretKey keyCcm, byte[] personalizationString, SecretKey keyMpan) {
    }

    /**
     * Derives the keys used for a permanent network key per CC:009F.01.00.11.090
     */
    public static NetworkKeyExpansion deriveNetworkKeys(SecretKey permanentNetworkKey) throws ZWaveCryptoException {
        // @formatter:off
        /*
         * 3.6.4.7.3.1 CKDF-NetworkKeyExpand (PNK, ConstantNK) -> {KeyCCM, PersonalizationString, KeyMPAN}
         *      o ConstantNK = 0x55 repeated 15 times
         *      o T1 = CMAC(PNK, ConstantNK | 0x01)
         *      o T2 = CMAC(PNK, T1 | ConstantNK | 0x02)
         *      o T3 = CMAC(PNK, T2 | ConstantNK | 0x03)
         *      o T4 = CMAC(PNK, T3 | ConstantNK | 0x04)
         *      o KeyCCM = T1, PersonalizationString = T2 | T3, KeyMPAN = T4
         */
        // @formatter:on
        byte[] t1 = performAesCmac(permanentNetworkKey, CKDF_NETWORK_KEY_EXPAND_CONSTANT, new byte[] { 0x01 });
        byte[] t2 = performAesCmac(permanentNetworkKey, t1, CKDF_NETWORK_KEY_EXPAND_CONSTANT, new byte[] { 0x02 });
        byte[] t3 = performAesCmac(permanentNetworkKey, t2, CKDF_NETWORK_KEY_EXPAND_CONSTANT, new byte[] { 0x03 });
        byte[] t4 = performAesCmac(permanentNetworkKey, t3, CKDF_NETWORK_KEY_EXPAND_CONSTANT, new byte[] { 0x04 });
        return new NetworkKeyExpansion(new SecretKeySpec(t1, "AES"), ArrayUtils.addAll(t2, t3),
                new SecretKeySpec(t4, "AES"));
    }

    @VisibleForTesting
    byte[] computeMei(SecretKey noncePrkKey) throws ZWaveCryptoException {
        // @formatter:off
        /*
         * 3.6.4.9.1.1.2 CKDF-MEI-Expand
         * CKDF-MEI-Expand(NoncePRK, ConstEntropyInput) -> MEI
         *  The Input is defined by:
         *      o NoncePRK is the pseudo random value obtained in the Extract step.
         *      o ConstEntropyInput = 0x88 repeated 15 times
         *  The Output is obtained by:
         *      o T0 = ConstEntropyInput | 0x00
         *      o T1 = CMAC(NoncePRK, T0 | ConstEntropyInput | 0x01)
         *      o T2 = CMAC(NoncePRK, T1 | ConstEntropyInput | 0x02)
         *      o MEI = T1 | T2
         */
        // @formatter:on
        int constLength = CONST_ENTROPHY_INPUT_CONSTANT.length;
        byte[] t0 = new byte[constLength + 1];
        System.arraycopy(CONST_ENTROPHY_INPUT_CONSTANT, 0, t0, 0, constLength);
        t0[constLength] = 0x00;
        byte[] T1 = performAesCmac(noncePrkKey, t0, CONST_ENTROPHY_INPUT_CONSTANT, new byte[] { 0x01 });
        byte[] T2 = performAesCmac(noncePrkKey, T1, CONST_ENTROPHY_INPUT_CONSTANT, new byte[] { 0x02 });
        return ArrayUtils.addAll(T1, T2);
    }

    public static byte[] performAesCmac(SecretKey secretKey, byte[]... dataToMacArray) throws ZWaveCryptoException {
        try {
            // As of java 17, AESCMAC is not supported in the JDK, so we use BouncyCastle
            Mac mac = Mac.getInstance("AESCMAC", new BouncyCastleProvider()); // TODO: consolidate usage of BC
            mac.init(secretKey);
            for (byte[] bytes : dataToMacArray) {
                mac.update(bytes);
            }
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new ZWaveCryptoException("Error during AES-CMAC encryption", e);
        }
    }

    /**
     * Helper method to only log stack traces when debugging is active
     *
     * @param logger the logger
     * @param exception the exception
     */
    public static Exception exceptionToLog(Logger logger, Exception e) {
        if (logger.isDebugEnabled()) {
            return e;
        } else {
            return null;
        }
    }

    // TODO: DB delete
    public static void main(String[] args) {
        try {
            BitSet bitSet = new BitSet(8); // All zeros
            // Echo[0] - CC:009F.01.06.11.00D The including node MUST set this flag to ‘0’.
            // bitSet.flip(0, 7);
            // Request CSA[1] - we don't support this, so set to zero
            bitSet.set(7);
            byte[] bytes = bitSet.toByteArray();
            System.out.print(bitSet.size() + "  " + bytes.length);
            if (bytes.length == 0) {
                System.out.print(" 0");
            } else {
                System.out.print(" " + bytes[0]);
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
