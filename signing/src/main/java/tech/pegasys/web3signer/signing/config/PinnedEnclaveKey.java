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
package tech.pegasys.web3signer.signing.config;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The enclave signer's TLS public key that Web3Signer checked against the enclave's attestation
 * document when it last provisioned it, held in memory only. The signing connections accept this
 * key and no other; until the first provisioning none is pinned and they accept nothing.
 */
public final class PinnedEnclaveKey {
  private final AtomicReference<byte[]> key = new AtomicReference<>();

  /** A pin that holds no key yet. */
  public PinnedEnclaveKey() {}

  /** A pin that already holds {@code subjectPublicKeyInfo}. */
  public PinnedEnclaveKey(final byte[] subjectPublicKeyInfo) {
    pin(subjectPublicKeyInfo);
  }

  /**
   * Replaces the pinned key: handshakes from now on accept {@code subjectPublicKeyInfo} only.
   * Connections already open keep the key they were opened with.
   */
  public void pin(final byte[] subjectPublicKeyInfo) {
    key.set(subjectPublicKeyInfo.clone());
  }

  /** The DER SubjectPublicKeyInfo of the pinned key, or empty before the first provisioning. */
  public Optional<byte[]> get() {
    return Optional.ofNullable(key.get()).map(byte[]::clone);
  }
}
