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
package tech.pegasys.web3signer.signing;

import tech.pegasys.web3signer.signing.config.EnclaveSignerParameters;

/** Enabled enclave signer settings for tests. */
public record TestEnclaveSignerParameters(
    String address, int maxConnections, int requestTimeoutMillis)
    implements EnclaveSignerParameters {
  public TestEnclaveSignerParameters(final String address) {
    this(address, 4);
  }

  public TestEnclaveSignerParameters(final String address, final int maxConnections) {
    this(address, maxConnections, 5000);
  }

  @Override
  public boolean isEnabled() {
    return true;
  }

  @Override
  public String getAddress() {
    return address;
  }

  @Override
  public int getMaxConnections() {
    return maxConnections;
  }

  @Override
  public int getRequestTimeoutMillis() {
    return requestTimeoutMillis;
  }
}
