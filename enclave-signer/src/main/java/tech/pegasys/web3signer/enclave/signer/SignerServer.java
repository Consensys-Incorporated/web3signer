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
import tech.pegasys.web3signer.enclave.transport.Connection;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.enclave.transport.Listener;
import tech.pegasys.web3signer.enclave.transport.Tls;
import tech.pegasys.web3signer.enclave.transport.TlsConnection;

import java.io.IOException;
import java.net.ConnectException;
import java.security.cert.X509Certificate;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.net.ssl.SSLException;

/**
 * Accept loop of the enclave signer. One platform thread per connection, up to a maximum. Every
 * connection is TLS from its first byte, with a client certificate; the handshake runs on the
 * connection's thread. When a trust certificate is installed, every connection accepted before is
 * closed.
 */
public final class SignerServer implements AutoCloseable {
  private static final long MIN_ACCEPT_BACKOFF_MILLIS = 100;
  private static final long MAX_ACCEPT_BACKOFF_MILLIS = 1000;

  private final Listener listener;
  private final SignerContext context;
  private final Watchdog watchdog;

  /** The open connections, each with whether a trust certificate was installed when accepted. */
  private final Map<Connection, Boolean> active = new ConcurrentHashMap<>();

  /** Only the accept thread starts connection threads, so the builder needs no locking. */
  private final Thread.Builder connectionThreads =
      Thread.ofPlatform().name("enclave-signer-connection-", 1).daemon(true);

  private volatile boolean closed;
  private Thread acceptThread;

  /**
   * @param watchdog records the requests of every connection; started, or not, by the caller
   */
  public SignerServer(
      final Listener listener, final SignerContext context, final Watchdog watchdog) {
    this.listener = listener;
    this.context = context;
    this.watchdog = watchdog;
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
    long backoff = MIN_ACCEPT_BACKOFF_MILLIS;
    while (!closed) {
      final Connection connection;
      try {
        connection = listener.accept();
      } catch (final IOException e) {
        if (!closed) {
          // transport messages are fixed text and numbers, errno included
          Log.error("accept failed: " + e.getMessage(), e);
          // while the error lasts (EMFILE, ENOMEM, ...), do not spin on it
          if (!pause(backoff)) {
            return;
          }
          backoff = Math.min(backoff * 2, MAX_ACCEPT_BACKOFF_MILLIS);
        }
        continue;
      }
      backoff = MIN_ACCEPT_BACKOFF_MILLIS;
      startServing(connection);
    }
  }

  /**
   * Serves {@code connection} on a thread of its own. A connection that the server has no room for,
   * or that arrives while it closes, or for which there is no thread, is closed.
   */
  private void startServing(final Connection connection) {
    if (active.size() >= Protocol.MAX_CONNECTIONS) {
      Log.warn("refused connection: " + Protocol.MAX_CONNECTIONS + " connections open");
      connection.close();
      return;
    }
    // installs only ever happen, so a trust installed now is the one the handshake checks against
    final boolean trusted = context.trust().isInstalled();
    active.put(connection, trusted);
    if (closed) {
      // close() may have walked the active connections before this one was added
      active.remove(connection);
      connection.close();
      return;
    }
    if (!trusted && context.trust().isInstalled()) {
      // a trust installed between the check and the put: the install may have closed the untrusted
      // connections before this one was added
      active.remove(connection);
      connection.close();
      return;
    }
    try {
      connectionThreads.start(() -> serve(connection, trusted));
    } catch (final RuntimeException | Error e) {
      // no thread for this connection: give up on it, not on the others
      active.remove(connection);
      connection.close();
      Log.error("connection thread failed", e);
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

  private void serve(final Connection connection, final boolean trusted) {
    try {
      final Connection secure;
      try {
        secure = TlsConnection.handshake(connection, context.channel().newServerEngine());
      } catch (final IOException e) {
        if (!closed) {
          Log.warn("TLS handshake failed: " + handshakeFailure(e));
        }
        return;
      }
      // the engine needs a client certificate
      final X509Certificate[] client = Tls.peerChain(secure.tlsSession().orElseThrow());
      new ConnectionHandler(
              secure,
              context,
              client,
              trusted,
              () -> closeUntrustedConnections(connection),
              watchdog)
          .run();
    } catch (final SSLException e) {
      if (!closed) {
        // JSSE messages may carry text the peer chose: the class only
        Log.warn("connection ended: " + e.getClass().getSimpleName());
      }
    } catch (final IOException e) {
      if (!closed) {
        // peer-triggerable; these messages are fixed text and numbers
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
   * The reason of a failed handshake, as fixed text: the message of our own {@link
   * ConnectException} for a peer that went away, else the class, since JSSE messages may carry text
   * the peer chose.
   */
  private static String handshakeFailure(final IOException e) {
    return e instanceof ConnectException ? e.getMessage() : e.getClass().getSimpleName();
  }

  /**
   * Closes every connection accepted before the trust certificate was installed except {@code
   * installer}, before the install is answered, so that from then on only trusted connections are
   * open. A connection accepted since did its handshake against the trust certificate. Closed now,
   * not at their next request, so that idle ones keep none of the {@link Protocol#MAX_CONNECTIONS}.
   *
   * @param installer the connection whose LOAD_TRUST installed the trust certificate; it stays
   *     open, trusted
   */
  void closeUntrustedConnections(final Connection installer) {
    int count = 0;
    for (final Map.Entry<Connection, Boolean> entry : active.entrySet()) {
      if (!entry.getValue() && !entry.getKey().equals(installer)) {
        entry.getKey().close();
        count++;
      }
    }
    Log.info("trust certificate installed: closed " + count + " other connections accepted before");
  }

  @Override
  public void close() {
    closed = true;
    listener.close();
    for (final Connection connection : active.keySet()) {
      connection.close();
    }
  }
}
