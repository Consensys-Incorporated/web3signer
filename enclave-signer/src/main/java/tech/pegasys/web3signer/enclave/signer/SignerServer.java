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
import tech.pegasys.web3signer.enclave.signer.keys.Blst;
import tech.pegasys.web3signer.enclave.signer.keys.KeyTable;
import tech.pegasys.web3signer.enclave.transport.Connection;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.enclave.transport.Listener;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.security.SecureRandom;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** Accept loop of the enclave signer. One platform thread per connection, up to a maximum. */
public final class SignerServer implements AutoCloseable {
  public static final int DEFAULT_MAX_CONNECTIONS = 64;
  private static final long MIN_ACCEPT_BACKOFF_MILLIS = 100;
  private static final long MAX_ACCEPT_BACKOFF_MILLIS = 1000;
  private static final SecureRandom RANDOM = new SecureRandom();

  private final Listener listener;
  private final KeyTable keys;
  private final Blst blst;
  private final EvidenceProvider evidenceProvider;
  private final int platform;
  private final int maxConnections;
  private final String version;
  private final byte[] bootId = new byte[Protocol.BOOT_ID_SIZE];
  private final Set<Connection> active = ConcurrentHashMap.newKeySet();
  private volatile boolean closed;

  /** False from the start until a LOAD_KEYS is answered OK; see {@link #initialized()}. */
  private volatile boolean initialized;

  private Thread acceptThread;

  public SignerServer(
      final Listener listener,
      final Blst blst,
      final EvidenceProvider evidenceProvider,
      final int platform,
      final int maxConnections,
      final String version) {
    this.listener = listener;
    this.keys = new KeyTable();
    this.blst = blst;
    this.evidenceProvider = evidenceProvider;
    this.platform = platform;
    this.maxConnections = maxConnections;
    this.version = version;
    RANDOM.nextBytes(bootId);
  }

  public synchronized void start() {
    if (acceptThread == null) {
      acceptThread = Thread.ofPlatform().name("enclave-signer-accept").start(this::acceptLoop);
    }
  }

  public EnclaveAddress address() {
    return listener.address();
  }

  /** Blocks until the server is closed. */
  public void awaitTermination() throws InterruptedException {
    acceptThread.join();
  }

  private void acceptLoop() {
    long accepted = 0;
    long backoff = MIN_ACCEPT_BACKOFF_MILLIS;
    while (!closed) {
      final Connection connection;
      try {
        connection = listener.accept();
      } catch (final IOException e) {
        if (!closed) {
          Log.error("accept failed", e);
          // while the error lasts (EMFILE, ENOMEM, ...), do not spin on it
          if (!pause(backoff)) {
            return;
          }
          backoff = Math.min(backoff * 2, MAX_ACCEPT_BACKOFF_MILLIS);
        }
        continue;
      }
      backoff = MIN_ACCEPT_BACKOFF_MILLIS;
      if (active.size() >= maxConnections) {
        Log.warn("refused connection: " + maxConnections + " connections open");
        connection.close();
        continue;
      }
      active.add(connection);
      if (closed) {
        // close() may have walked the active connections before this one was added
        active.remove(connection);
        connection.close();
        break;
      }
      final long number = ++accepted;
      try {
        Thread.ofPlatform()
            .name("enclave-signer-connection-" + number)
            .daemon(true)
            .start(() -> serve(connection));
      } catch (final RuntimeException | Error e) {
        // no thread for this connection: give up on it, not on the others
        active.remove(connection);
        connection.close();
        Log.error("connection thread failed", e);
      }
    }
  }

  /** Sleeps; false when interrupted, with the interrupt flag kept. */
  private static boolean pause(final long millis) {
    try {
      Thread.sleep(millis);
      return true;
    } catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
      return false;
    }
  }

  private void serve(final Connection connection) {
    try (Arena arena = Arena.ofConfined()) {
      new ConnectionHandler(connection, this, arena).run();
    } catch (final IOException e) {
      if (!closed) {
        // a peer can cause this at will; the messages of these exceptions are fixed text and
        // numbers
        Log.warn("connection ended: " + e.getMessage());
      }
    } catch (final RuntimeException | Error e) {
      Log.error("connection failed", e);
    } finally {
      active.remove(connection);
      connection.close();
    }
  }

  /**
   * Whether a LOAD_KEYS has been answered OK since the start, whatever its counts. Until then SIGN
   * and GET_PUBLIC_KEYS answer NOT_INITIALIZED, so that a host can tell a restarted signer that has
   * lost its keys from one that does not hold a key.
   */
  boolean initialized() {
    return initialized;
  }

  void markInitialized() {
    initialized = true;
  }

  KeyTable keys() {
    return keys;
  }

  Blst blst() {
    return blst;
  }

  EvidenceProvider evidenceProvider() {
    return evidenceProvider;
  }

  int platform() {
    return platform;
  }

  String version() {
    return version;
  }

  byte[] bootId() {
    return bootId;
  }

  @Override
  public void close() {
    closed = true;
    listener.close();
    for (final Connection connection : active) {
      connection.close();
    }
  }
}
