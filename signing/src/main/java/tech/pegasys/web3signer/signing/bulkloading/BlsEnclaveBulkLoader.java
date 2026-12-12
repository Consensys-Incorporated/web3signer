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
package tech.pegasys.web3signer.signing.bulkloading;

import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.client.EnclaveException;
import tech.pegasys.web3signer.enclave.client.EnclaveUnavailableException;
import tech.pegasys.web3signer.enclave.protocol.Messages.Status;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.keystorage.common.MappedResults;
import tech.pegasys.web3signer.signing.ArtifactSigner;
import tech.pegasys.web3signer.signing.EnclaveBlsArtifactSigner;
import tech.pegasys.web3signer.signing.SignerUnavailableException;
import tech.pegasys.web3signer.signing.config.EnclaveSignerParameters;
import tech.pegasys.web3signer.signing.config.EnclaveTlsContexts;
import tech.pegasys.web3signer.signing.config.PinnedEnclaveKey;

import java.io.Closeable;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import javax.net.ssl.SSLContext;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Loads one signer per key held by an enclave signer. Owns the {@link EnclaveClient} that every
 * returned signer shares, closed by {@link #close()}. Also answers {@link #status()} for the health
 * check, through a second client with a short timeout so that a hung enclave signer cannot hold the
 * check for long.
 *
 * <p>A failed {@link #load()} returns the signers of the last successful one, with an error, so
 * that a reload during an enclave signer outage keeps its keys known: signing them fails as
 * unavailable rather than as unknown keys.
 *
 * <p>{@link #status()} also tells whether those signers still match the keys the enclave signer
 * holds. Within one boot the enclave signer only adds keys, so the boot id and the key count are
 * enough to tell.
 */
public class BlsEnclaveBulkLoader implements Closeable {
  private static final Logger LOG = LogManager.getLogger();
  private static final long STATUS_TIMEOUT_MILLIS = 500;

  /** How the signers of the last successful {@link #load()} compare with the enclave signer. */
  public enum LoadedSigners {
    /** Same boot and key count: the signers match the keys the enclave signer holds. */
    CURRENT,
    /** Same boot, more keys: the enclave signer was given keys that have no signer yet. */
    KEYS_ADDED,
    /**
     * Another boot: the enclave signer restarted, so it may not hold every key that has a signer.
     * Also reported for fewer keys in the same boot, which the protocol rules out.
     */
    RESTARTED,
    /** No load has succeeded yet. */
    NOT_LOADED
  }

  /**
   * Answer of the enclave signer to {@code STATUS}.
   *
   * @param keyCount number of keys the enclave signer holds
   * @param bootId random id the enclave signer chose at start, as hex
   * @param loadedSigners how the signers of the last successful load compare with these
   */
  public record EnclaveSignerStatus(long keyCount, String bootId, LoadedSigners loadedSigners) {}

  /** The signers of a successful load, and the boot of the enclave signer they came from. */
  private record Load(List<ArtifactSigner> signers, String bootId) {}

  private final EnclaveAddress address;
  private final EnclaveClient client;
  private final EnclaveClient statusClient;
  private final PinnedEnclaveKey pinned;
  // null until a load succeeds
  private volatile Load lastLoad;

  /**
   * Creates the clients without connecting; connections are opened on demand, and accept only the
   * enclave key that {@code pinned} holds at the time of their handshake.
   *
   * @throws IllegalArgumentException when the enclave signer address is invalid, the max
   *     connections are fewer than 2 or {@link Protocol#MAX_CONNECTIONS} or more, the request
   *     timeout is under 1 ms, or the TLS keystore does not load
   */
  public BlsEnclaveBulkLoader(
      final EnclaveSignerParameters parameters, final PinnedEnclaveKey pinned) {
    address = EnclaveAddress.parseConnect(parameters.getAddress());
    parameters.validateMaxConnections();
    parameters.validateRequestTimeout();
    this.pinned = pinned;
    // the pin is looked up at every handshake, so provisioning may come later
    final SSLContext tls =
        EnclaveTlsContexts.webSigner(
            parameters.getTlsKeyStoreFile(), parameters.getTlsKeyStorePasswordFile(), pinned);
    client =
        EnclaveClient.create(
            address,
            tls,
            new EnclaveClient.Options(
                parameters.getMaxConnections() - 1,
                Duration.ofMillis(parameters.getRequestTimeoutMillis())));
    // the last connection, with a short timeout, so that status() never waits behind signing
    statusClient =
        EnclaveClient.create(
            address,
            tls,
            new EnclaveClient.Options(
                1,
                Duration.ofMillis(
                    Math.min(STATUS_TIMEOUT_MILLIS, parameters.getRequestTimeoutMillis()))));
  }

  /**
   * Asks the enclave signer for its status, and compares it with the last successful {@link
   * #load()}. The wait for the connection, and connect, write and read each, are bounded by {@value
   * #STATUS_TIMEOUT_MILLIS} ms (or the configured request timeout, if shorter), and the TLS
   * handshake of a new connection by twice that; a stale connection is replaced once.
   *
   * @throws SignerUnavailableException on any failure, for example when the enclave signer does not
   *     answer, speaks another protocol version, or this loader is closed
   */
  public EnclaveSignerStatus status() {
    // read before asking: keys are only added within a boot, so the answer can only hold as many
    // keys as this load or more, while a reload that finished meanwhile could hold more
    final Load load = lastLoad;
    final Status status;
    try {
      status = statusClient.status();
    } catch (final RuntimeException e) {
      throw new SignerUnavailableException(e);
    }
    return new EnclaveSignerStatus(
        status.keyCount(), status.bootId(), compare(load, status.bootId(), status.keyCount()));
  }

  /**
   * How the signers of the last successful {@link #load()} compare with an enclave signer of boot
   * {@code bootId} that holds {@code keyCount} keys, as another connection's {@code STATUS} reports
   * them.
   */
  public LoadedSigners compareWith(final String bootId, final long keyCount) {
    return compare(lastLoad, bootId, keyCount);
  }

  private static LoadedSigners compare(final Load load, final String bootId, final long keyCount) {
    if (load == null) {
      return LoadedSigners.NOT_LOADED;
    }
    final long loaded = load.signers().size();
    if (!load.bootId().equals(bootId) || keyCount < loaded) {
      return LoadedSigners.RESTARTED;
    }
    return keyCount > loaded ? LoadedSigners.KEYS_ADDED : LoadedSigners.CURRENT;
  }

  /**
   * Loads one signer per key the enclave signer holds. Before Web3Signer has provisioned the
   * enclave signer for the first time no key is pinned, so there is nothing to load yet: no request
   * is made, nothing is logged as a failure, and the result counts one error, since no key is
   * loaded. The supervisor loads the signers once it has provisioned the enclave signer.
   *
   * @return the signers with no errors, or after a failure the signers of the last successful load
   *     with one error
   */
  public MappedResults<ArtifactSigner> load() {
    if (pinned.get().isEmpty()) {
      LOG.info("Enclave signer at {}: its keys load once Web3Signer has provisioned it", address);
      return MappedResults.newInstance(new ArrayList<>(), 1);
    }
    try {
      // taken before the listing: a restart in between can then only make status() report
      // RESTARTED, never CURRENT for keys from another boot
      final String bootId = client.status().bootId();
      final List<ArtifactSigner> signers = new ArrayList<>();
      for (final byte[] publicKey : client.publicKeys()) {
        signers.add(new EnclaveBlsArtifactSigner(client, publicKey));
      }
      LOG.info("Enclave signer at {}: {} keys", address, signers.size());
      lastLoad = new Load(List.copyOf(signers), bootId);
      return MappedResults.newInstance(signers, 0);
    } catch (final RuntimeException e) {
      if (isOutage(e)) {
        LOG.warn(
            "Unable to load keys from the enclave signer: {}",
            SignerUnavailableException.messageWithRootCause(e));
      } else if (e instanceof EnclaveException refused) {
        LOG.error("Unable to load keys from the enclave signer: {}", refused.getMessage());
      } else {
        LOG.error("Unable to load keys from the enclave signer", e);
      }
      final Load previous = lastLoad;
      final List<ArtifactSigner> kept = previous == null ? List.of() : previous.signers();
      if (!kept.isEmpty()) {
        LOG.warn("Keeping {} enclave signer keys from the last successful load", kept.size());
      }
      return MappedResults.newInstance(new ArrayList<>(kept), 1);
    }
  }

  /** An enclave signer that is down or not yet provisioned, which needs no stack trace. */
  private boolean isOutage(final RuntimeException e) {
    return e instanceof EnclaveUnavailableException
        || (e instanceof EnclaveException refused && refused.result() == Protocol.NOT_INITIALIZED);
  }

  /**
   * Stops reusing the signing and status connections opened so far, which may lead to an enclave
   * whose key is no longer pinned; later requests open new connections, which accept only the key
   * pinned then.
   */
  public void retireConnections() {
    client.retireConnections();
    statusClient.retireConnections();
  }

  @Override
  public void close() {
    client.close();
    statusClient.close();
  }
}
