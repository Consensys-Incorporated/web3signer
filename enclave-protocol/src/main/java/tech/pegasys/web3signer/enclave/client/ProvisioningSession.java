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
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedTrust;
import tech.pegasys.web3signer.enclave.protocol.Messages.Status;
import tech.pegasys.web3signer.enclave.protocol.Messages.UnwrapDekRequest;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.protocol.UnsupportedProtocolVersionException;
import tech.pegasys.web3signer.enclave.transport.CertificateRefusedException;
import tech.pegasys.web3signer.enclave.transport.Connection;
import tech.pegasys.web3signer.enclave.transport.Tls;

import java.io.Closeable;
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Loads sealed BLS keys into the enclave signer. The enclave gives evidence for a fresh release
 * key, a key broker releases the data key to that release key, the enclave unwraps it, checks the
 * trust certificate sealed under it, and then opens the sealed keys with it.
 *
 * <p>Every step runs on one connection: the enclave keeps the release key and the data key only for
 * that connection, so nothing is retried. An I/O error, a malformed answer or a signer of another
 * protocol version closes the session. Not thread safe.
 *
 * <p>Each read waits up to the session's response timeout, sized for {@code LOAD_KEYS}. Every other
 * request has a deadline of its own, the request timeout: an answer that has not come by then
 * closes the session, and the request fails with a transient {@link EnclaveUnavailableException}.
 */
public final class ProvisioningSession implements Closeable {
  /**
   * How long a request other than {@code LOAD_KEYS} may take by default: the signer ends itself on
   * one that runs longer than {@link Protocol#REQUEST_TIME_LIMIT}, plus a margin for the network.
   */
  public static final Duration REQUEST_TIMEOUT = Protocol.REQUEST_TIME_LIMIT.plusSeconds(10);

  /** Closes the sessions of late answers; its one daemon thread starts with the first request. */
  private static final ScheduledThreadPoolExecutor DEADLINES =
      new ScheduledThreadPoolExecutor(
          1,
          runnable ->
              Thread.ofPlatform()
                  .name("enclave-provisioning-deadline")
                  .daemon(true)
                  .unstarted(runnable));

  static {
    // a cancelled deadline must not keep its session reachable until its time has passed
    DEADLINES.setRemoveOnCancelPolicy(true);
  }

  private final EnclaveClient client;
  private final Connection connection;
  private final Duration requestTimeout;

  /**
   * @param requestTimeout the deadline of every request but {@code LOAD_KEYS}
   */
  ProvisioningSession(
      final EnclaveClient client, final Connection connection, final Duration requestTimeout) {
    this.client = client;
    this.connection = connection;
    this.requestTimeout = requestTimeout;
  }

  /**
   * The signer's status: platform, key count, boot id and version.
   *
   * @throws UnsupportedProtocolVersionException when the signer speaks another protocol version;
   *     retrying cannot help
   */
  public Status status() {
    return status(requestTimeout);
  }

  /**
   * The signer's status, with {@code timeout} in place of the request timeout: for a first status
   * that waits for a signer that is still starting.
   *
   * @throws UnsupportedProtocolVersionException when the signer speaks another protocol version;
   *     retrying cannot help
   */
  public Status status(final Duration timeout) {
    return send(Protocol.STATUS, Messages.encodeStatusRequest(), timeout, Messages::decodeStatus);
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
   * to the enclave. {@code LOAD_KEYS} needs it first.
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
   * counts.
   *
   * @throws PartialLoadException when a request fails after earlier ones succeeded; their keys stay
   *     in the enclave, and the exception carries their counts. A request that failed other than by
   *     a refusal may have loaded its keys as well
   */
  public KeyLoadCounts loadKeys(final List<SealedKey> keys) {
    KeyLoadCounts total = KeyLoadCounts.EMPTY;
    for (int from = 0; from < keys.size(); from += Protocol.MAX_LOAD_KEYS) {
      final List<SealedKey> chunk =
          keys.subList(from, Math.min(keys.size(), from + Protocol.MAX_LOAD_KEYS));
      try {
        total =
            total.plus(
                send(
                    Protocol.LOAD_KEYS,
                    Messages.encodeSealedKeys(chunk),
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

  /**
   * {@code LOAD_KEYS} has only the response timeout of each read; every other request also has the
   * request timeout.
   */
  private <T> T send(final int opcode, final byte[] body, final BodyDecoder<T> decoder) {
    return opcode == Protocol.LOAD_KEYS
        ? exchange(opcode, body, decoder)
        : send(opcode, body, requestTimeout, decoder);
  }

  /**
   * Sends a request whose answer must come within {@code timeout}. Each read waits up to the
   * response timeout, which can be far longer, so the connection is closed from another thread once
   * the answer is late.
   *
   * @throws EnclaveUnavailableException (transient) when the answer did not come in time; the
   *     session is closed
   */
  private <T> T send(
      final int opcode, final byte[] body, final Duration timeout, final BodyDecoder<T> decoder) {
    final AtomicBoolean waiting = new AtomicBoolean(true);
    final ScheduledFuture<?> deadline =
        DEADLINES.schedule(
            () -> {
              if (waiting.compareAndSet(true, false)) {
                client.closeConnection(connection);
              }
            },
            timeout.toNanos(),
            TimeUnit.NANOSECONDS);
    try {
      final T answer = exchange(opcode, body, decoder);
      if (waiting.compareAndSet(true, false)) {
        return answer;
      }
      // the deadline closed the connection just after the answer came in
    } catch (final EnclaveException refused) {
      // an answer: the deadline must not close the session now
      waiting.set(false);
      throw refused;
    } catch (final EnclaveUnavailableException e) {
      if (waiting.compareAndSet(true, false)) {
        throw e;
      }
      // the deadline closed the connection: the signer was slow, the connection did not drop
    } finally {
      deadline.cancel(false);
    }
    throw new EnclaveUnavailableException(
        "The enclave did not answer "
            + Protocol.opcodeName(opcode)
            + " within "
            + timeout.toMillis()
            + " ms");
  }

  private <T> T exchange(final int opcode, final byte[] body, final BodyDecoder<T> decoder) {
    try {
      return decoder.decode(client.sendAndReceive(connection, opcode, body));
    } catch (final EnclaveException refused) {
      throw refused; // a refusal leaves the session usable
    } catch (final IOException e) {
      client.closeConnection(connection);
      // in TLS 1.3 a refused client certificate shows with the first answer
      throw e instanceof CertificateRefusedException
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
