/*
 * Copyright 2020 ConsenSys AG.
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

import org.apache.tuweni.bytes.Bytes;

public interface ArtifactSigner {

  String getIdentifier();

  ArtifactSignature<?> sign(final Bytes message);

  KeyType getKeyType();

  /**
   * Whether the key manager API may delete this signer's key. False unless the signer allows it, so
   * that a signer type nobody thought about is never deleted by accident.
   */
  default boolean isDeletable() {
    return false;
  }

  /**
   * Whether {@link #sign(Bytes)} signs any message. False for a signer that signs only typed
   * requests, so callers that sign raw data, such as commit-boost, leave it out.
   */
  default boolean signsAnyMessage() {
    return true;
  }
}
