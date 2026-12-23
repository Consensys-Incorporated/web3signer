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
package tech.pegasys.web3signer.enclave.signer;

import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.signer.channel.EnclaveChannel;
import tech.pegasys.web3signer.enclave.signer.channel.TrustCertificate;
import tech.pegasys.web3signer.enclave.signer.keys.Blst;
import tech.pegasys.web3signer.enclave.signer.keys.KeyTable;

import java.security.SecureRandom;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * What every connection of one signer shares: the keys and the means to use them, and what STATUS
 * reports.
 *
 * @param evidenceProvider issues the evidence of GET_EVIDENCE
 * @param unwrappers opens the release blob of UNWRAP_DEK, by {@code Protocol.BLOB_FORMAT_*}; a
 *     format that is not a key here is unsupported
 * @param platform the platform reported by STATUS
 * @param version the version reported by STATUS
 * @param bootId random per signer instance, reported by STATUS: a host that sees it change knows
 *     the signer restarted and lost its keys
 * @param random the one source of randomness of the signer, for the release keys and the boot id.
 *     Thread-safe, so every connection shares it
 * @param initialized false from the start until a LOAD_KEYS is answered OK, whatever its counts.
 *     Until then signing and GET_PUBLIC_KEYS answer NOT_INITIALIZED, so that a host can tell a
 *     restarted signer that has lost its keys from one that does not hold a key.
 * @param evidenceRunning true while a GET_EVIDENCE runs on any connection: one runs at a time
 * @param channel the TLS key of this signer instance, which every connection's handshake presents
 *     and GET_EVIDENCE binds into the evidence
 * @param trust the trust certificate, installed by the first LOAD_TRUST that verifies and kept
 *     until the signer restarts; once installed, the handshake admits only client certificates that
 *     it accepts
 */
@SuppressWarnings("ArrayRecordComponent")
public record SignerContext(
    KeyTable keys,
    Blst blst,
    EvidenceProvider evidenceProvider,
    Map<Integer, DekUnwrapper> unwrappers,
    int platform,
    String version,
    byte[] bootId,
    SecureRandom random,
    AtomicBoolean initialized,
    AtomicBoolean evidenceRunning,
    EnclaveChannel channel,
    TrustCertificate trust) {

  /**
   * A context with no keys and no trust certificate, a new boot id, a new TLS key and a new source
   * of randomness.
   */
  public static SignerContext create(
      final Blst blst,
      final EvidenceProvider evidenceProvider,
      final Map<Integer, DekUnwrapper> unwrappers,
      final int platform,
      final String version) {
    final SecureRandom random = new SecureRandom();
    final byte[] bootId = new byte[Protocol.BOOT_ID_SIZE];
    random.nextBytes(bootId);
    final TrustCertificate trust = new TrustCertificate();
    return new SignerContext(
        new KeyTable(),
        blst,
        evidenceProvider,
        Map.copyOf(unwrappers),
        platform,
        version,
        bootId,
        random,
        new AtomicBoolean(),
        new AtomicBoolean(),
        new EnclaveChannel(random, trust),
        trust);
  }
}
