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
package tech.pegasys.web3signer.enclave.client;

import tech.pegasys.web3signer.enclave.client.EnclaveClient.BodyDecoder;
import tech.pegasys.web3signer.enclave.protocol.Messages;
import tech.pegasys.web3signer.enclave.protocol.Messages.Evidence;
import tech.pegasys.web3signer.enclave.protocol.Messages.KeyLoadCounts;
import tech.pegasys.web3signer.enclave.protocol.Messages.LoadKeysRequest;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedTrust;
import tech.pegasys.web3signer.enclave.protocol.Messages.Status;
import tech.pegasys.web3signer.enclave.protocol.Messages.UnwrapDekRequest;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.protocol.UnsupportedProtocolVersionException;
import tech.pegasys.web3signer.enclave.transport.Connection;
import tech.pegasys.web3signer.enclave.transport.Tls;

import java.io.Closeable;
import java.io.IOException;
import java.util.List;
import java.util.Optional;

/**
 * Loads sealed BLS keys into the enclave signer. The enclave gives evidence for a fresh release
 * key, a key broker releases the data key to that release key, the enclave unwraps it, checks the
 * trust certificate sealed under it, and then opens the sealed keys with it.
 *
 * <p>The enclave keeps the release key and the unwrapped data key only for this connection, until
 * {@code LOAD_TRUST} stores the data key for the whole signer; {@code LOAD_KEYS} may then come on
 * this or a later connection, and the last one deletes it. The first {@code LOAD_TRUST} of an
 * enclave closes every connection, this one included, so {@code LOAD_KEYS} then needs a new
 * session. Nothing is retried. An I/O error, a malformed answer or a signer of another protocol
 * version closes the session. Not thread safe.
 */
public final class ProvisioningSession implements Closeable {
  private final EnclaveClient client;
  private final Connection connection;

  ProvisioningSession(final EnclaveClient client, final Connection connection) {
    this.client = client;
    this.connection = connection;
  }

  /**
   * The signer's status: platform, key count, whether a trust certificate is installed, boot id and
   * version.
   *
   * @throws UnsupportedProtocolVersionException when the signer speaks another protocol version;
   *     retrying cannot help
   */
  public Status status() {
    return send(Protocol.STATUS, Messages.encodeStatusRequest(), Messages::decodeStatus);
  }

  /**
   * Asks the enclave for evidence bound to a fresh release key of its own.
   *
   * @param nonce at most {@value Protocol#MAX_NONCE_SIZE} bytes, bound into the evidence
   */
  public Evidence evidence(final byte[] nonce) {
    return send(Protocol.GET_EVIDENCE, Messages.encodeNonce(nonce), Messages::decodeEvidence);
  }

  /** Hands the release blob for the release key of the last {@code GET_EVIDENCE} to the enclave. */
  public void unwrapDek(final int format, final byte[] blob) {
    send(
        Protocol.UNWRAP_DEK,
        Messages.encodeUnwrapDekRequest(new UnwrapDekRequest(format, blob)),
        body -> {
          Messages.decodeUnwrapDekResponse(body);
          return null;
        });
  }

  /**
   * Hands the bundle's trust certificate, sealed under the data key of the last {@code UNWRAP_DEK},
   * to the enclave, which then stores that data key for {@code LOAD_KEYS}. When no trust
   * certificate was installed before, the enclave closes this session after answering.
   */
  public void loadTrust(final SealedTrust trust) {
    send(
        Protocol.LOAD_TRUST,
        Messages.encodeLoadTrustRequest(trust),
        body -> {
          Messages.decodeLoadTrustResponse(body);
          return null;
        });
  }

  /**
   * The DER SubjectPublicKeyInfo of the enclave's TLS key on this connection, or empty when the
   * connection is not TLS.
   */
  public Optional<byte[]> enclavePublicKey() {
    return connection
        .tlsSession()
        .flatMap(Tls::peerCertificate)
        .map(certificate -> certificate.getPublicKey().getEncoded());
  }

  /**
   * Loads sealed keys in requests of at most {@value Protocol#MAX_LOAD_KEYS} and adds up the
   * counts. The last request is marked as such, so the signer deletes its data key after it.
   *
   * @throws PartialLoadException when a request fails after earlier ones succeeded; their keys stay
   *     in the enclave, and the exception carries their counts. A request that failed other than by
   *     a refusal may have loaded its keys as well
   */
  public KeyLoadCounts loadKeys(final List<SealedKey> keys) {
    KeyLoadCounts total = KeyLoadCounts.EMPTY;
    for (int from = 0; from < keys.size(); from += Protocol.MAX_LOAD_KEYS) {
      final int to = Math.min(keys.size(), from + Protocol.MAX_LOAD_KEYS);
      final List<SealedKey> chunk = keys.subList(from, to);
      try {
        total =
            total.plus(
                send(
                    Protocol.LOAD_KEYS,
                    Messages.encodeLoadKeysRequest(new LoadKeysRequest(to == keys.size(), chunk)),
                    body -> Messages.decodeKeyLoadCounts(body, chunk.size())));
      } catch (final EnclaveException | EnclaveUnavailableException e) {
        if (from == 0) {
          throw e;
        }
        throw new PartialLoadException(total, e);
      }
    }
    return total;
  }

  private <T> T send(final int opcode, final byte[] body, final BodyDecoder<T> decoder) {
    try {
      return decoder.decode(client.sendAndReceive(connection, opcode, body));
    } catch (final EnclaveException refused) {
      throw refused; // a refusal leaves the session usable
    } catch (final IOException e) {
      client.closeConnection(connection);
      // in TLS 1.3 a refused client certificate shows with the first answer
      throw EnclaveClient.refusesClientCertificate(e)
          ? EnclaveClient.certificateRefused(e)
          : new EnclaveUnavailableException("Provisioning connection failed", e);
    } catch (final Throwable e) {
      // anything else, a version mismatch or an Error included, leaves the session unusable
      client.closeConnection(connection);
      throw e;
    }
  }

  @Override
  public void close() {
    client.closeConnection(connection);
  }
}
