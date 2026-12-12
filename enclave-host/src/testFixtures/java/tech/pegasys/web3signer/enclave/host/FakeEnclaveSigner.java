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
import tech.pegasys.web3signer.enclave.protocol.Messages.LoadKeysRequest;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedTrust;
import tech.pegasys.web3signer.enclave.protocol.Messages.UnwrapDekRequest;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.transport.Connection;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.enclave.transport.Listener;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki.Identity;
import tech.pegasys.web3signer.enclave.transport.Tls;
import tech.pegasys.web3signer.enclave.transport.TlsConnection;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateParsingException;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedTrustManager;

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
 * key, checked against its public key.
 *
 * <p>It follows the real signer's connection rules:
 *
 * <ul>
 *   <li>TLS with a fresh self-signed key per start and per {@link #restart()}; every client must
 *       present a certificate. Before a trust certificate is installed any certificate passes the
 *       handshake and the connection is untrusted: it may only call {@code STATUS}, {@code
 *       GET_EVIDENCE}, {@code UNWRAP_DEK} and {@code LOAD_TRUST} (key calls answer {@code
 *       NOT_INITIALIZED}, {@code LOAD_KEYS} {@code INVALID_STATE}). Afterwards only certificates
 *       the trust certificate accepts pass the handshake.
 *   <li>{@code UNWRAP_DEK} leaves the data key pending on its connection. {@code LOAD_TRUST} checks
 *       the trust certificate under it, and that the certificate accepts the connection's own
 *       client certificate, then stores the key for the whole signer, replacing the stored one.
 *       {@code LOAD_KEYS} needs a trusted connection and the stored key; the request marked last
 *       deletes it, whatever its outcome.
 *   <li>The first install answers {@code OK}, then closes every connection. A connection accepted
 *       before it is closed unanswered at its next request.
 * </ul>
 */
public final class FakeEnclaveSigner implements AutoCloseable {
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final String ENCLAVE_NAME = "web3signer enclave signer";
  private static final int DIGITAL_SIGNATURE = 0;
  private static final int KEY_CERT_SIGN = 5;
  private static final String KEY_USAGE_OID = "2.5.29.15";

  /** The TLS context of one start, and the public key it presents. */
  private record Channel(SSLContext context, PublicKey publicKey) {}

  private final Listener listener;
  private final Thread acceptThread;
  private final Set<Connection> connections = ConcurrentHashMap.newKeySet();
  private final Set<Thread> serveThreads = ConcurrentHashMap.newKeySet();
  private final Map<Bytes, BLSSecretKey> keys = new ConcurrentHashMap<>();
  private final AtomicInteger loadRequests = new AtomicInteger();
  private final List<byte[]> evidenceNonces = new CopyOnWriteArrayList<>();
  private final AtomicInteger unwrapRequests = new AtomicInteger();
  private final AtomicInteger acceptedConnections = new AtomicInteger();
  private volatile byte[] bootId;
  private volatile Channel channel;
  private volatile int loadRequestLimit = Integer.MAX_VALUE;
  private volatile boolean dropAfterLoadKeys;
  private volatile boolean silentAfterLoadKeys;
  private final Set<Integer> unanswered = ConcurrentHashMap.newKeySet();
  private volatile Duration loadKeysDelay = Duration.ZERO;
  private volatile boolean answering = true;
  private volatile boolean silent;
  private volatile int protocolVersion = Protocol.VERSION;
  private volatile Runnable afterFirstInstall = () -> {};
  // guarded by this
  private X509Certificate trustCertificate;
  private byte[] storedDek;

  public FakeEnclaveSigner() {
    bootId = newBootId();
    channel = newChannel();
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

  /** The DER SubjectPublicKeyInfo of the TLS key of this start. */
  public byte[] tlsPublicKey() {
    return channel.publicKey().getEncoded();
  }

  /**
   * A client context that presents {@link TestChannelPki#client()} and accepts the TLS key of this
   * start only, as Web3Signer pins the provisioned key.
   */
  public SSLContext clientContext() {
    final TestChannelPki pki = TestChannelPki.shared();
    return pki.clientContext(pki.client(), channel.publicKey());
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

  /** The number of connections accepted so far, whatever became of them. */
  public int acceptedConnections() {
    return acceptedConnections.get();
  }

  /** The installed trust certificate. */
  public synchronized Optional<X509Certificate> trustCertificate() {
    return Optional.ofNullable(trustCertificate);
  }

  /** Whether a data key is stored for {@code LOAD_KEYS}. */
  public synchronized boolean hasStoredDataKey() {
    return storedDek != null;
  }

  /** Holds {@code key} as if it had been provisioned. */
  public void hold(final BLSKeyPair key) {
    keys.put(key.getPublicKey().toBytesCompressed(), key.getSecretKey());
  }

  /**
   * Installs {@code certificate} as if another provisioning had, without a data key. Connections
   * open now stay untrusted.
   */
  public synchronized void installTrust(final X509Certificate certificate) {
    trustCertificate = certificate;
  }

  /**
   * Runs {@code action} once the first install has answered and closed every connection, before a
   * new connection starts its TLS handshake: for example {@link #restart()}, an enclave restart
   * between the install and the provisioner's reconnect.
   */
  public void afterFirstInstall(final Runnable action) {
    afterFirstInstall = action;
  }

  /**
   * Restarts the signer at the same address: a new boot id and TLS key, no keys, no trust
   * certificate, no data key; every open connection is closed.
   */
  public void restart() {
    synchronized (this) {
      bootId = newBootId();
      channel = newChannel();
      keys.clear();
      trustCertificate = null;
      zeroStoredDek();
    }
    connections.forEach(Connection::close);
  }

  /**
   * Presents a new TLS key from the next connection on, keeping the boot id, the trust certificate,
   * the keys and the data key: another endpoint that reports this signer's boot id.
   */
  public synchronized void replaceTlsKey() {
    channel = newChannel();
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

  private static byte[] newBootId() {
    final byte[] id = new byte[Protocol.BOOT_ID_SIZE];
    RANDOM.nextBytes(id);
    return id;
  }

  private Channel newChannel() {
    final Identity identity = TestChannelPki.shared().selfSigned(ENCLAVE_NAME);
    return new Channel(
        Tls.context(TestChannelPki.keyManagers(identity), new ClientTrust(), null),
        identity.certificate().getPublicKey());
  }

  private synchronized boolean trustInstalled() {
    return trustCertificate != null;
  }

  private synchronized X509Certificate installedTrust() {
    return trustCertificate;
  }

  private void zeroStoredDek() {
    if (storedDek != null) {
      Arrays.fill(storedDek, (byte) 0);
      storedDek = null;
    }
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
      acceptedConnections.incrementAndGet();
      serveThreads.add(
          Thread.ofPlatform().daemon(true).start(() -> new Session(connection).serve()));
    }
  }

  /** Provisioning state of one connection, as in the real enclave signer. */
  private final class Session {
    private final Connection raw;
    // whether a trust certificate was installed before the handshake, which then checked the
    // client certificate against it
    private boolean trusted;
    private X509Certificate clientCertificate;
    private KeyPair releaseKey;
    private byte[] pendingDek;
    private boolean closeAllAfterAnswer;

    /**
     * @param raw the accepted connection, which {@code connections} holds
     */
    Session(final Connection raw) {
      this.raw = raw;
    }

    void serve() {
      try (raw) {
        final Channel current;
        synchronized (FakeEnclaveSigner.this) {
          trusted = trustCertificate != null;
          current = channel;
        }
        final SSLEngine engine = Tls.serverEngine(current.context());
        engine.setNeedClientAuth(true);
        final TlsConnection connection = TlsConnection.handshake(raw, engine);
        clientCertificate =
            Tls.peerCertificate(connection.tlsSession().orElseThrow()).orElseThrow();
        // whether this connection stopped answering after a LOAD_KEYS
        boolean stalled = false;
        while (answering) {
          final Frame request = Frames.readRequest(connection);
          if (!trusted && trustInstalled()) {
            return; // accepted before the install: closed unanswered
          }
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
          final Frame answer = answer(request);
          if (closeAllAfterAnswer) {
            // under the lock, so that no new connection starts its handshake before the action
            synchronized (FakeEnclaveSigner.this) {
              // the connections open now, before the answer: the provisioner's reconnect comes
              // after the install and must not be closed with them
              final List<Connection> open = List.copyOf(connections);
              Frames.write(connection, answer);
              open.forEach(Connection::close);
              afterFirstInstall.run();
            }
            return;
          }
          Frames.write(connection, answer);
          if (dropAfterLoadKeys && request.kind() == Protocol.LOAD_KEYS) {
            return;
          }
          stalled = silentAfterLoadKeys && request.kind() == Protocol.LOAD_KEYS;
        }
      } catch (final IOException e) {
        // peer gone, refused at the handshake, or closed by close()
      } finally {
        connections.remove(raw);
        discardPendingDek();
      }
    }

    private Frame answer(final Frame request) throws IOException {
      return switch (request.kind()) {
        case Protocol.STATUS -> ok(request, status());
        case Protocol.GET_EVIDENCE -> evidence(request);
        case Protocol.UNWRAP_DEK -> unwrapDek(request);
        case Protocol.LOAD_TRUST -> loadTrust(request);
        case Protocol.LOAD_KEYS -> loadKeys(request);
        case Protocol.GET_PUBLIC_KEYS,
            Protocol.SIGN,
            Protocol.SIGN_BLOCK,
            Protocol.SIGN_ATTESTATION,
            Protocol.SIGN_OBJECT_ROOT ->
            trusted
                ? error(request, Protocol.UNSUPPORTED, "not supported by the fake")
                : error(request, Protocol.NOT_INITIALIZED, "provision the enclave first");
        default -> error(request, Protocol.UNSUPPORTED, "not supported by the fake");
      };
    }

    private byte[] status() {
      final byte[] body =
          Messages.encodeStatus(
              Protocol.PLATFORM_DEV, 1, keys.size(), trustInstalled(), bootId, "fake");
      // the protocol version is the first byte of a STATUS answer
      body[0] = (byte) protocolVersion;
      return body;
    }

    private void discardPendingDek() {
      if (pendingDek != null) {
        Arrays.fill(pendingDek, (byte) 0);
        pendingDek = null;
      }
    }

    private Frame evidence(final Frame request) throws IOException {
      evidenceNonces.add(Messages.decodeNonce(request.body()));
      discardPendingDek();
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
      discardPendingDek();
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
        pendingDek = opened;
      } catch (final CMSException | RuntimeException e) {
        return error(request, Protocol.UNWRAP_FAILED, "the release blob did not open");
      }
      return ok(request, Messages.encodeUnwrapDekResponse());
    }

    private Frame loadTrust(final Frame request) throws IOException {
      final byte[] dek = pendingDek;
      // used up whatever the outcome: stored on success, discarded otherwise
      pendingDek = null;
      if (dek == null) {
        return error(request, Protocol.INVALID_STATE, "no data key: UNWRAP_DEK first");
      }
      final SealedTrust trust = Messages.decodeLoadTrustRequest(request.body());
      final X509Certificate certificate;
      try {
        certificate = checkedTrust(trust, dek);
      } catch (final TrustRejected e) {
        Arrays.fill(dek, (byte) 0);
        return error(request, Protocol.TRUST_REJECTED, e.getMessage());
      }
      synchronized (FakeEnclaveSigner.this) {
        if (trustCertificate != null && !trustCertificate.equals(certificate)) {
          Arrays.fill(dek, (byte) 0);
          return error(request, Protocol.TRUST_REJECTED, "another trust certificate is installed");
        }
        zeroStoredDek();
        storedDek = dek;
        if (trustCertificate == null) {
          trustCertificate = certificate;
          closeAllAfterAnswer = true;
        }
      }
      return ok(request, Messages.encodeLoadTrustResponse());
    }

    private X509Certificate checkedTrust(final SealedTrust trust, final byte[] dek)
        throws TrustRejected {
      try (AesGcm gcm = new AesGcm(dek)) {
        gcm.open(
            SealedTrust.additionalData(trust.certificate()),
            new AesGcm.Sealed(trust.nonce(), trust.tag()));
      } catch (final GeneralSecurityException | RuntimeException e) {
        throw new TrustRejected("the trust certificate is not sealed under this data key");
      }
      final X509Certificate certificate;
      try {
        certificate =
            (X509Certificate)
                CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(trust.certificate()));
        if (!Arrays.equals(certificate.getEncoded(), trust.certificate())) {
          throw new TrustRejected("the trust certificate is not exactly one DER certificate");
        }
      } catch (final CertificateException e) {
        throw new TrustRejected("the trust certificate does not parse");
      }
      final boolean[] keyUsage = certificate.getKeyUsage();
      if (keyUsage == null && certificate.getExtensionValue(KEY_USAGE_OID) != null) {
        throw new TrustRejected("the trust certificate has a key usage that cannot be read");
      }
      if (certificate.getBasicConstraints() >= 0 && keyUsage != null && !keyUsage[KEY_CERT_SIGN]) {
        throw new TrustRejected(
            "the trust certificate is a CA whose key usage does not allow certificate signing");
      }
      final String rejection = rejection(certificate, clientCertificate);
      if (rejection != null) {
        throw new TrustRejected(
            "the trust certificate does not accept this connection: " + rejection);
      }
      return certificate;
    }

    private Frame loadKeys(final Frame request) throws IOException {
      if (!trusted) {
        return error(
            request, Protocol.INVALID_STATE, "untrusted connection: reconnect after LOAD_TRUST");
      }
      final LoadKeysRequest load = Messages.decodeLoadKeysRequest(request.body());
      synchronized (FakeEnclaveSigner.this) {
        if (storedDek == null) {
          return error(request, Protocol.INVALID_STATE, "no data key: LOAD_TRUST first");
        }
        try {
          if (loadRequests.incrementAndGet() > loadRequestLimit) {
            return error(request, Protocol.KEY_LIMIT_REACHED, "refused by the fake");
          }
          return ok(request, Messages.encodeKeyLoadCounts(load(load.keys(), storedDek)));
        } finally {
          if (load.last()) {
            zeroStoredDek();
          }
        }
      }
    }
  }

  private KeyLoadCounts load(final List<SealedKey> entries, final byte[] dek) {
    long loaded = 0;
    long duplicates = 0;
    long rejected = 0;
    for (final SealedKey entry : entries) {
      final Bytes publicKey = Bytes.wrap(entry.pubKey());
      // opened even when held, as the real signer does: a damaged entry is rejected either way
      final BLSSecretKey secret = open(entry, dek);
      if (secret == null) {
        rejected++;
      } else if (keys.putIfAbsent(publicKey, secret) == null) {
        loaded++;
      } else {
        duplicates++;
      }
    }
    return new KeyLoadCounts(loaded, duplicates, rejected);
  }

  /** The secret, or null when the entry does not open or does not match its public key. */
  private static BLSSecretKey open(final SealedKey entry, final byte[] dek) {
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

  /**
   * Why {@code trust} does not accept {@code client}, or null when it does, as the real signer
   * decides: a CA certificate accepts a certificate it issued that is not a CA itself, with
   * extended key usage clientAuth; any other certificate only itself; both must be valid now.
   */
  private static String rejection(final X509Certificate trust, final X509Certificate client) {
    try {
      trust.checkValidity();
    } catch (final CertificateException e) {
      return "the trust certificate is not valid now";
    }
    try {
      client.checkValidity();
    } catch (final CertificateException e) {
      return "the client certificate is not valid now";
    }
    if (trust.getBasicConstraints() < 0) {
      return trust.equals(client) ? null : "the client certificate is not the trust certificate";
    }
    if (client.getBasicConstraints() >= 0) {
      return "the client certificate is a CA certificate";
    }
    try {
      final List<String> usages = client.getExtendedKeyUsage();
      if (usages == null || !usages.contains(Tls.CLIENT_AUTH)) {
        return "the client certificate does not allow TLS client authentication";
      }
    } catch (final CertificateParsingException e) {
      return "the client certificate does not allow TLS client authentication";
    }
    final boolean[] keyUsage = client.getKeyUsage();
    if (keyUsage == null && client.getExtensionValue(KEY_USAGE_OID) != null) {
      return "the client certificate has a key usage that cannot be read";
    }
    if (keyUsage != null && !keyUsage[DIGITAL_SIGNATURE]) {
      return "the client certificate key usage does not allow digital signatures";
    }
    return issuedBy(client, trust)
        ? null
        : "the client certificate is not issued by the trust certificate";
  }

  /** Whether {@code ca} issued {@code certificate} directly: a PKIX path of one under it. */
  private static boolean issuedBy(final X509Certificate certificate, final X509Certificate ca) {
    try {
      final PKIXParameters parameters = new PKIXParameters(Set.of(new TrustAnchor(ca, null)));
      parameters.setRevocationEnabled(false);
      CertPathValidator.getInstance("PKIX")
          .validate(
              CertificateFactory.getInstance("X.509").generateCertPath(List.of(certificate)),
              parameters);
      return true;
    } catch (final CertPathValidatorException | InvalidAlgorithmParameterException e) {
      return false;
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException("PKIX validation is not available", e);
    }
  }

  /** The trust certificate was not installed; the message says why. */
  private static final class TrustRejected extends Exception {
    private static final long serialVersionUID = 1L;

    TrustRejected(final String message) {
      super(message, null, false, false);
    }
  }

  /**
   * Accepts any client chain while no trust certificate is installed, afterwards only one the trust
   * certificate accepts.
   */
  private final class ClientTrust extends X509ExtendedTrustManager {

    private void checkClient(final X509Certificate[] chain) throws CertificateException {
      if (chain == null || chain.length == 0) {
        throw new CertificateException("no client certificate");
      }
      final X509Certificate trust = installedTrust();
      if (trust == null) {
        return;
      }
      final String rejection = rejection(trust, chain[0]);
      if (rejection != null) {
        throw new CertificateException(rejection);
      }
    }

    @Override
    public void checkClientTrusted(final X509Certificate[] chain, final String authType)
        throws CertificateException {
      checkClient(chain);
    }

    @Override
    public void checkClientTrusted(
        final X509Certificate[] chain, final String authType, final Socket socket)
        throws CertificateException {
      checkClient(chain);
    }

    @Override
    public void checkClientTrusted(
        final X509Certificate[] chain, final String authType, final SSLEngine engine)
        throws CertificateException {
      checkClient(chain);
    }

    @Override
    public void checkServerTrusted(final X509Certificate[] chain, final String authType)
        throws CertificateException {
      throw new CertificateException("not a client");
    }

    @Override
    public void checkServerTrusted(
        final X509Certificate[] chain, final String authType, final Socket socket)
        throws CertificateException {
      throw new CertificateException("not a client");
    }

    @Override
    public void checkServerTrusted(
        final X509Certificate[] chain, final String authType, final SSLEngine engine)
        throws CertificateException {
      throw new CertificateException("not a client");
    }

    @Override
    public X509Certificate[] getAcceptedIssuers() {
      return new X509Certificate[0];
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
