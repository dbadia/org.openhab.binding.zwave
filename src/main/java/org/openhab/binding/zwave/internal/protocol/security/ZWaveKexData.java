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

import java.util.Collections;
import java.util.List;

import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveKeyType;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2ECDHProfile;
import org.openhab.binding.zwave.internal.protocol.security.enums.ZWaveS2KexScheme;

/**
 * Holder for KEX_SET and KEX_REPORT data.
 * Both sets of data are sent to the other node, then later confirmed once encryption is enabled
 * <p/>
 * Note that the echo bit is not in this object as it is to be excluded from the comparison
 *
 * @author Dave Badia
 *
 */
public class ZWaveKexData {
    private boolean clientSideAuthentication;

    private List<ZWaveS2KexScheme> kexSchemesList;
    private List<ZWaveS2ECDHProfile> ecdhProfileList;
    private List<ZWaveKeyType> keyTypeList;

    /**
     * KEX_REPORT friendly constructor - accepts a list of schemes and a list of ecdhprofiles
     */
    public ZWaveKexData(boolean clientSideAuthentication, List<ZWaveS2KexScheme> kexSchemesList,
            List<ZWaveS2ECDHProfile> ecdhProfileList, List<ZWaveKeyType> keyTypeList) {
        super();
        this.clientSideAuthentication = clientSideAuthentication;
        this.keyTypeList = keyTypeList;
        this.kexSchemesList = kexSchemesList;
        this.ecdhProfileList = ecdhProfileList;
    }

    /**
     * KEX_SET friendly constructor - accepts a single scheme and a single ecdhprofile
     */
    public ZWaveKexData(boolean clientSideAuthentication, ZWaveS2KexScheme kexScheme, ZWaveS2ECDHProfile ecdhProfile,
            List<ZWaveKeyType> keyTypeList) {
        this.clientSideAuthentication = clientSideAuthentication;
        this.keyTypeList = keyTypeList;
        this.kexSchemesList = Collections.singletonList(kexScheme);
        this.ecdhProfileList = Collections.singletonList(ecdhProfile);
    }

    public boolean isClientSideAuthentication() {
        return clientSideAuthentication;
    }

    public List<ZWaveS2KexScheme> getKexSchemesList() {
        return kexSchemesList;
    }

    public List<ZWaveS2ECDHProfile> getEcdhProfileList() {
        return ecdhProfileList;
    }

    public List<ZWaveKeyType> getKeyTypeList() {
        return keyTypeList;
    }

    @Override
    public String toString() {
        StringBuilder builder = new StringBuilder();
        builder.append("csa=");
        builder.append(clientSideAuthentication);
        builder.append(", kexSchemes=");
        builder.append(kexSchemesList);
        builder.append(", ecdhProfiles=");
        builder.append(ecdhProfileList);
        builder.append(", keyTypes=");
        builder.append(keyTypeList);
        return builder.toString();
    }

    @Override
    public int hashCode() {
        final int prime = 31;
        int result = 1;
        result = prime * result + ((ecdhProfileList == null) ? 0 : ecdhProfileList.hashCode());
        result = prime * result + (clientSideAuthentication ? 1231 : 1237);
        result = prime * result + ((keyTypeList == null) ? 0 : keyTypeList.hashCode());
        result = prime * result + ((kexSchemesList == null) ? 0 : kexSchemesList.hashCode());
        return result;
    }

    public boolean equalsIgnoreEcho(ZWaveKexData other) {
        if (other == null) {
            return false;
        }
        if (ecdhProfileList == null) {
            if (other.ecdhProfileList != null) {
                return false;
            }
        } else if (!ecdhProfileList.equals(other.ecdhProfileList)) {
            return false;
        }
        if (clientSideAuthentication != other.clientSideAuthentication) {
            return false;
        }
        if (keyTypeList == null) {
            if (other.keyTypeList != null) {
                return false;
            }
        } else if (!keyTypeList.equals(other.keyTypeList)) {
            return false;
        }
        if (kexSchemesList == null) {
            if (other.kexSchemesList != null) {
                return false;
            }
        } else if (!kexSchemesList.equals(other.kexSchemesList)) {
            return false;
        }
        return true;
    }

}
