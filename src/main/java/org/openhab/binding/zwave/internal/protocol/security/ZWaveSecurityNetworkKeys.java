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

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import javax.crypto.SecretKey;

import org.openhab.binding.zwave.internal.protocol.security.crypto.ZWaveCryptoRuntimeException;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveKeyType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class ZWaveSecurityNetworkKeys {
    private static final Logger logger = LoggerFactory.getLogger(ZWaveSecurityNetworkKeys.class);

    /**
     * Start with the full list of ZWaveS2KeyType, then remove as the keys get added. What's left over is what we need
     * to generate
     */
    private List<ZWaveKeyType> keysToGenerate = null;
    private Map<ZWaveKeyType, SecretKey> keyTable = new ConcurrentHashMap<>();

    public ZWaveSecurityNetworkKeys() {
        this.keysToGenerate = ZWaveKeyType.valuesWeakestToStrongest(false);
    }

    public void addKey(ZWaveKeyType keyType, SecretKey key) {
        if (keyTable.containsKey(keyType)) {
            throw new IllegalStateException("Netowrk kek " + keyType + " already exists in key table");
        }
        if (keysToGenerate.remove(keyType) == false) {
            throw new IllegalStateException("Programmatic error - Tried to remove networkKeyType " + keyType
                    + " but it wasn't in keysToGenerate");
        }
        keyTable.put(keyType, key);
    }

    public List<ZWaveKeyType> missingKeys() {
        return new ArrayList<>(keysToGenerate);
    }

    public boolean hasKey(ZWaveKeyType keyType) {
        return keyTable.containsKey(keyType);
    }

    public SecretKey getKey(ZWaveKeyType keyType) {
        SecretKey secretKey = keyTable.get(keyType);
        if (secretKey == null) {
            throw new ZWaveCryptoRuntimeException("Network key does not exist: " + keyType);
        }
        return secretKey;
    }

}
