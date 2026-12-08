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

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.teku.bls.BLSSecretKey;
import tech.pegasys.web3signer.enclave.protocol.Frames;
import tech.pegasys.web3signer.enclave.protocol.Frames.Frame;
import tech.pegasys.web3signer.enclave.protocol.Messages;
import tech.pegasys.web3signer.enclave.protocol.Messages.Evidence;
import tech.pegasys.web3signer.enclave.protocol.Messages.KeyLoadCounts;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedTrust;
import tech.pegasys.web3signer.enclave.protocol.Messages.UnwrapDekRequest;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.transport.Connection;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.enclave.transport.Listener;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;
import tech.pegasys.web3signer.enclave.transport.Tls;
import tech.pegasys.web3signer.enclave.transport.TlsConnection;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;
import javax.net.ssl.SSLContext;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.jcajce.JceKeyTransEnvelopedRecipient;

/**
 * A dev platform enclave signer on {@code tcp:127.0.0.1:<free port>} that answers {@code STATUS},
 * {@code GET_EVIDENCE}, {@code UNWRAP_DEK}, {@code LOAD_TRUST} and {@code LOAD_KEYS}. It does the
 * same crypto as the real one: a fresh RSA release key per {@code GET_EVIDENCE}, a CMS unwrap of
 * the data key, an AES-GCM check of the trust certificate's tag, and an AES-GCM open of each sealed
 * key, checked against its public key. It records the trust certificate but does not authorize
 * requests. Like the real one it speaks TLS, with {@link TestChannelPki#enclave()}'s key, which
 * {@link TestChannelPki#clientContext()} pins.
 */
public final class FakeEnclaveSigner implements AutoCloseable {
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final SSLContext TLS = TestChannelPki.shared().enclaveContext();

  private final Listener listener;
  private final Thread acceptThread;
  private final Set<Connection> connections = ConcurrentHashMap.newKeySet();
  private final Set<Thread> serveThreads = ConcurrentHashMap.newKeySet();
  private final Map<Bytes, BLSSecretKey> keys = new ConcurrentHashMap<>();
  private final byte[] bootId = new byte[Protocol.BOOT_ID_SIZE];
  private final AtomicInteger loadRequests = new AtomicInteger();
  private final List<byte[]> evidenceNonces = new CopyOnWriteArrayList<>();
  private final AtomicInteger unwrapRequests = new AtomicInteger();
  private volatile int loadRequestLimit = Integer.MAX_VALUE;
  private volatile boolean dropAfterLoadKeys;
  private volatile boolean silentAfterLoadKeys;
  private final Set<Integer> unanswered = ConcurrentHashMap.newKeySet();
  private volatile Duration loadKeysDelay = Duration.ZERO;
  private volatile boolean answering = true;
  private volatile boolean silent;
  private volatile int protocolVersion = Protocol.VERSION;
  private volatile X509Certificate trustCertificate;

  public FakeEnclaveSigner() {
    RANDOM.nextBytes(bootId);
    try {
      listener = EnclaveAddress.tcp("127.0.0.1", 0).listen();
    } catch (final IOException e) {
      throw new UncheckedIOException(e);
    }
    acceptThread = Thread.ofPlatform().daemon(true).start(this::acceptLoop);
  }

  public static List<BLSKeyPair> randomKeys(final int count) {
    return IntStream.range(0, count).mapToObj(i -> BLSKeyPair.random(RANDOM)).toList();
  }

  public EnclaveAddress address() {
    return listener.address();
  }

  /** Whether a loaded key opened to the secret of {@code key}. */
  public boolean holds(final BLSKeyPair key) {
    final BLSSecretKey held = keys.get(key.getPublicKey().toBytesCompressed());
    return held != null && held.equals(key.getSecretKey());
  }

  public int keyCount() {
    return keys.size();
  }

  /** The nonce of each {@code GET_EVIDENCE} so far, in order. */
  public List<byte[]> evidenceNonces() {
    return evidenceNonces.stream().map(byte[]::clone).toList();
  }

  /** The number of {@code UNWRAP_DEK} requests so far, whatever their outcome. */
  public int unwrapRequests() {
    return unwrapRequests.get();
  }

  /** The trust certificate of the last {@code LOAD_TRUST} that verified. */
  public Optional<X509Certificate> trustCertificate() {
    return Optional.ofNullable(trustCertificate);
  }

  /** Holds {@code key} as if it had been provisioned. */
  public void hold(final BLSKeyPair key) {
    keys.put(key.getPublicKey().toBytesCompressed(), key.getSecretKey());
  }

  /**
   * Whether to answer: while not, every connection is closed unanswered, as a proxy in front of an
   * enclave that is not up yet.
   */
  public void setAnswering(final boolean answering) {
    this.answering = answering;
  }

  /**
   * Whether to read requests and never answer them, keeping each connection open: a proxy that
   * accepts but whose enclave hangs, or a network that drops the answers.
   */
  public void setSilent(final boolean silent) {
    this.silent = silent;
  }

  /** Answers {@code STATUS} as a signer of protocol {@code version}. */
  public void setProtocolVersion(final int version) {
    protocolVersion = version;
  }

  /** Closes the connection right after answering each {@code LOAD_KEYS}, as a crashed proxy. */
  public void dropConnectionAfterLoadKeys() {
    dropAfterLoadKeys = true;
  }

  /**
   * Keeps the connection open but answers nothing more on it after each {@code LOAD_KEYS}, as an
   * enclave that hangs once the keys are in.
   */
  public void stopAnsweringAfterLoadKeys() {
    silentAfterLoadKeys = true;
  }

  /** Reads requests of {@code kind} and never answers them, keeping the connection open. */
  public void neverAnswer(final int kind) {
    unanswered.add(kind);
  }

  /** Answers each {@code LOAD_KEYS} only after {@code delay}, as a large batch takes time. */
  public void delayLoadKeys(final Duration delay) {
    loadKeysDelay = delay;
  }

  /**
   * Refuses every {@code LOAD_KEYS} request after the first {@code requests}, as a full enclave.
   */
  public void refuseLoadKeysAfter(final int requests) {
    loadRequestLimit = requests;
  }

  private void acceptLoop() {
    while (true) {
      final Connection connection;
      try {
        connection = listener.accept();
      } catch (final IOException e) {
        return;
      }
      connections.add(connection);
      serveThreads.add(
          Thread.ofPlatform().daemon(true).start(() -> new Session(connection).serve()));
    }
  }

  /** Provisioning state of one connection, as in the real enclave signer. */
  private final class Session {
    private final Connection raw;
    private KeyPair releaseKey;
    private byte[] dek;
    private boolean trustLoaded;

    /**
     * @param raw the accepted connection, which {@code connections} holds
     */
    Session(final Connection raw) {
      this.raw = raw;
    }

    void serve() {
      try (raw) {
        final Connection connection = TlsConnection.handshake(raw, Tls.serverEngine(TLS));
        // whether this connection stopped answering after a LOAD_KEYS
        boolean stalled = false;
        while (answering) {
          final Frame request = Frames.readRequest(connection);
          if (silent || stalled || unanswered.contains(request.kind())) {
            continue;
          }
          if (request.kind() == Protocol.LOAD_KEYS && loadKeysDelay.isPositive()) {
            try {
              Thread.sleep(loadKeysDelay);
            } catch (final InterruptedException e) {
              return;
            }
          }
          Frames.write(connection, answer(request));
          if (request.kind() == Protocol.LOAD_KEYS) {
            if (dropAfterLoadKeys) {
              return;
            }
            stalled = silentAfterLoadKeys;
          }
        }
      } catch (final IOException e) {
        // peer gone, or closed by close()
      } finally {
        connections.remove(raw);
      }
    }

    private Frame answer(final Frame request) throws IOException {
      return switch (request.kind()) {
        case Protocol.STATUS -> ok(request, status());
        case Protocol.GET_EVIDENCE -> evidence(request);
        case Protocol.UNWRAP_DEK -> unwrapDek(request);
        case Protocol.LOAD_TRUST -> loadTrust(request);
        case Protocol.LOAD_KEYS -> loadKeys(request);
        default -> error(request, Protocol.UNSUPPORTED, "not supported by the fake");
      };
    }

    private byte[] status() {
      final byte[] body =
          Messages.encodeStatus(Protocol.PLATFORM_DEV, 1, keys.size(), bootId, "fake");
      // the protocol version is the first byte of a STATUS answer
      body[0] = (byte) protocolVersion;
      return body;
    }

    private Frame evidence(final Frame request) throws IOException {
      evidenceNonces.add(Messages.decodeNonce(request.body()));
      dek = null;
      trustLoaded = false;
      try {
        final KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048, RANDOM);
        releaseKey = generator.generateKeyPair();
      } catch (final GeneralSecurityException e) {
        throw new IllegalStateException(e);
      }
      // dev evidence is the release key itself
      final byte[] spki = releaseKey.getPublic().getEncoded();
      return ok(request, Messages.encodeEvidence(new Evidence(Protocol.EVIDENCE_DEV, spki, spki)));
    }

    private Frame unwrapDek(final Frame request) throws IOException {
      unwrapRequests.incrementAndGet();
      if (releaseKey == null) {
        return error(request, Protocol.INVALID_STATE, "no release key: GET_EVIDENCE first");
      }
      // one attempt per release key, whatever its outcome
      final KeyPair key = releaseKey;
      releaseKey = null;
      dek = null;
      trustLoaded = false;
      final UnwrapDekRequest unwrap = Messages.decodeUnwrapDekRequest(request.body());
      try {
        final RecipientInformation recipient =
            new CMSEnvelopedData(unwrap.blob())
                .getRecipientInfos()
                .getRecipients()
                .iterator()
                .next();
        final byte[] opened =
            recipient.getContent(new JceKeyTransEnvelopedRecipient(key.getPrivate()));
        if (opened.length != Protocol.DEK_SIZE) {
          return error(request, Protocol.UNWRAP_FAILED, "the release blob did not open");
        }
        dek = opened;
      } catch (final CMSException | RuntimeException e) {
        return error(request, Protocol.UNWRAP_FAILED, "the release blob did not open");
      }
      return ok(request, Messages.encodeUnwrapDekResponse());
    }

    private Frame loadTrust(final Frame request) throws IOException {
      if (dek == null) {
        return error(request, Protocol.INVALID_STATE, "no data key: UNWRAP_DEK first");
      }
      final SealedTrust trust = Messages.decodeLoadTrustRequest(request.body());
      try (AesGcm gcm = new AesGcm(dek)) {
        gcm.open(trust.certificate(), new AesGcm.Sealed(trust.nonce(), trust.tag()));
      } catch (final GeneralSecurityException | RuntimeException e) {
        return error(
            request,
            Protocol.TRUST_REJECTED,
            "the trust certificate is not sealed under this data key");
      }
      try {
        trustCertificate =
            (X509Certificate)
                CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(trust.certificate()));
      } catch (final CertificateException e) {
        return error(request, Protocol.TRUST_REJECTED, "the trust certificate does not parse");
      }
      trustLoaded = true;
      return ok(request, Messages.encodeLoadTrustResponse());
    }

    private Frame loadKeys(final Frame request) throws IOException {
      if (dek == null) {
        return error(request, Protocol.INVALID_STATE, "no data key: UNWRAP_DEK first");
      }
      if (!trustLoaded) {
        return error(request, Protocol.INVALID_STATE, "no trust certificate: LOAD_TRUST first");
      }
      if (loadRequests.incrementAndGet() > loadRequestLimit) {
        return error(request, Protocol.KEY_LIMIT_REACHED, "refused by the fake");
      }
      long loaded = 0;
      long duplicates = 0;
      long rejected = 0;
      for (final SealedKey entry : Messages.decodeSealedKeys(request.body())) {
        final Bytes publicKey = Bytes.wrap(entry.pubKey());
        // opened even when held, as the real signer does: a damaged entry is rejected either way
        final BLSSecretKey secret = open(entry);
        if (secret == null) {
          rejected++;
        } else if (keys.putIfAbsent(publicKey, secret) == null) {
          loaded++;
        } else {
          duplicates++;
        }
      }
      return ok(
          request, Messages.encodeKeyLoadCounts(new KeyLoadCounts(loaded, duplicates, rejected)));
    }

    /** The secret, or null when the entry does not open or does not match its public key. */
    private BLSSecretKey open(final SealedKey entry) {
      try (AesGcm gcm = new AesGcm(dek)) {
        final byte[] secret =
            gcm.open(entry.pubKey(), new AesGcm.Sealed(entry.nonce(), entry.ciphertext()));
        final BLSSecretKey key = BLSSecretKey.fromBytes(Bytes32.wrap(secret));
        final boolean matches =
            !key.toBytes().isZero()
                && key.toPublicKey().toBytesCompressed().equals(Bytes.wrap(entry.pubKey()));
        return matches ? key : null;
      } catch (final GeneralSecurityException | RuntimeException e) {
        return null;
      }
    }
  }

  private Frame ok(final Frame request, final byte[] body) {
    return new Frame(request.requestId(), Protocol.OK, body);
  }

  private Frame error(final Frame request, final int result, final String message) {
    return new Frame(request.requestId(), result, Messages.encodeErrorMessage(message));
  }

  /** Stops listening and drops every open connection, like a stopped enclave. */
  @Override
  public void close() {
    listener.close();
    // on Linux a socket is only closed once the thread blocked on it wakes, so wait for them
    join(acceptThread);
    connections.forEach(Connection::close);
    serveThreads.forEach(this::join);
  }

  private void join(final Thread thread) {
    try {
      thread.join(Duration.ofSeconds(5));
    } catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }
}
