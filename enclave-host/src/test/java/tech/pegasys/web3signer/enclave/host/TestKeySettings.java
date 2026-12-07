/*
 * Copyright 2026 Consensys Incorporated.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */
package tech.pegasys.web3signer.enclave.host;

import tech.pegasys.web3signer.enclave.protocol.KeySettings;

import java.util.Map;

/** Settings for tests that don't care about them. */
final class TestKeySettings {
  static final KeyBundle.Network NETWORK = new KeyBundle.Network(new byte[32], new byte[4]);
  static final KeySettings DEFAULT = KeySettings.of(new byte[32], new byte[4], false, false, null);
  static final KeySealer.Settings SETTINGS =
      new KeySealer.Settings(NETWORK, false, false, Map.of());

  private TestKeySettings() {}
}
