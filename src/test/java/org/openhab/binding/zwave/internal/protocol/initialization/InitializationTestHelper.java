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

package org.openhab.binding.zwave.internal.protocol.initialization;

import org.openhab.binding.zwave.internal.protocol.commandclass.ZWaveSecurity2CommandClass;

public class InitializationTestHelper {

    /**
     * Helper method so we can invoke {@link ZWaveNodeInitStageAdvancer#doSecureS2Stages(ZWaveSecurity2CommandClass)}
     * for junit testing without making the method public
     */
    public static void invokeDoSecureS2Stages(ZWaveNodeInitStageAdvancer advancer,
            ZWaveSecurity2CommandClass security2CommandClass) {
        advancer.doSecureS2Stages(security2CommandClass);
    }
}
