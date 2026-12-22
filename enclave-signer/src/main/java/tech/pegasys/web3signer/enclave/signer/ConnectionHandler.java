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

import static tech.pegasys.web3signer.enclave.protocol.Protocol.BAD_REQUEST;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.INTERNAL_ERROR;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.OK;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.RESOURCE_UNAVAILABLE;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.UNSUPPORTED;

import tech.pegasys.web3signer.enclave.protocol.Frames;
import tech.pegasys.web3signer.enclave.protocol.Frames.Frame;
import tech.pegasys.web3signer.enclave.protocol.Messages;
import tech.pegasys.web3signer.enclave.protocol.Messages.Evidence;
import tech.pegasys.web3signer.enclave.protocol.Messages.KeyLoadCounts;
import tech.pegasys.web3signer.enclave.protocol.Messages.PublicKeysRequest;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedTrust;
import tech.pegasys.web3signer.enclave.protocol.Messages.UnwrapDekRequest;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.protocol.SignRequests;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.ObjectRoot;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.UnsupportedSignTypeException;
import tech.pegasys.web3signer.enclave.signer.channel.TrustCertificate.TrustRejectedException;
import tech.pegasys.web3signer.enclave.signer.keys.KeyLoader;
import tech.pegasys.web3signer.enclave.signer.keys.KeyTable;
import tech.pegasys.web3signer.enclave.transport.Connection;

import java.io.EOFException;
import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;

/**
 * Serves one connection on its own thread: reads a request, answers it, and reads the next.
 *
 * <p>Trust: a connection accepted before a trust certificate was installed is <b>untrusted</b>. It
 * may call {@code STATUS}, {@code GET_EVIDENCE}, {@code UNWRAP_DEK} and {@code LOAD_TRUST}; key
 * calls answer {@code NOT_INITIALIZED} and {@code LOAD_KEYS} answers {@code INVALID_STATE}. The
 * {@code LOAD_TRUST} that installs the trust certificate has just checked this connection's client
 * certificate against it, with the rules of the handshake, so it makes this connection
 * <b>trusted</b> and closes every other untrusted one before its answer is sent. An untrusted
 * connection that still sends a request after the install is closed then, without an answer. A
 * connection accepted after the install passed a handshake against the trust certificate: it is
 * trusted from the start. Its client certificate is checked against the trust certificate again
 * before its first request, since a resumed TLS session skips the handshake's check. A trusted
 * connection may call everything.
 *
 * <p>Data keys belong to the connection: {@code GET_EVIDENCE} leaves a release key pending, for a
 * single {@code UNWRAP_DEK}, whose data key stays pending in turn. {@code LOAD_TRUST} checks the
 * trust certificate under the pending data key and that it accepts this connection's client
 * certificate; passed, the data key opens the entries of this connection's {@code LOAD_KEYS},
 * refused, it is zeroed. A new {@code GET_EVIDENCE} or the end of the connection zeroes them all.
 *
 * <p>Error messages go to the host: they never depend on secret data, and every unwrap failure gets
 * the same one.
 */
final class ConnectionHandler {
  private static final Reply UNKNOWN_KEY =
      Reply.refused(RESOURCE_UNAVAILABLE, "the enclave does not hold this key");
  private static final Reply UNWRAP_FAILED =
      Reply.refused(Protocol.UNWRAP_FAILED, "the release blob did not open");
  private static final Reply NOT_INITIALIZED =
      Reply.refused(Protocol.NOT_INITIALIZED, "no LOAD_KEYS answered OK since the start");
  private static final Reply EVIDENCE_RUNNING =
      Reply.refused(
          RESOURCE_UNAVAILABLE,
          "another GET_EVIDENCE is running: another process is provisioning or talking to this"
              + " enclave");
  private static final Reply NOT_PROVISIONED =
      Reply.refused(Protocol.NOT_INITIALIZED, "provision the enclave first");
  private static final Reply UNTRUSTED_LOAD_KEYS =
      Reply.refused(
          Protocol.INVALID_STATE,
          "LOAD_KEYS needs a trusted connection: the one that installed the trust certificate, or"
              + " one opened after");
  private static final String ROOT_MISMATCH_MESSAGE =
      "the signing root differs from the one the enclave computed";
  private static final Reply ROOT_MISMATCH =
      Reply.refused(Protocol.SIGNING_ROOT_MISMATCH, ROOT_MISMATCH_MESSAGE);

  @SuppressWarnings("ArrayRecordComponent")
  private record Reply(int result, byte[] body) {
    static Reply ok(final byte[] body) {
      return new Reply(OK, body);
    }

    static Reply refused(final int result, final String message) {
      return new Reply(result, Messages.encodeErrorMessage(message));
    }
  }

  private final Connection connection;
  private final SignerContext context;
  private final X509Certificate[] clientChain;

  /** Fixed at accept, and set by the LOAD_TRUST that installs the trust certificate. */
  private boolean trusted;

  private final Runnable closeOtherUntrustedConnections;
  private final Watchdog watchdog;

  /** Release key of the last GET_EVIDENCE, used for at most one UNWRAP_DEK. */
  private PrivateKey pendingReleaseKey;

  /** The data key of the last UNWRAP_DEK, until a LOAD_TRUST passes it or zeroes it. */
  private byte[] pendingDataKey;

  /** The data key of the last LOAD_TRUST that passed, for LOAD_KEYS. */
  private byte[] dataKey;

  /**
   * @param clientChain the chain the client presented in the TLS handshake, its own certificate
   *     first
   * @param trusted whether a trust certificate was installed before the handshake began, so that
   *     the handshake checked {@code clientChain} against it
   * @param closeOtherUntrustedConnections closes every connection of the signer accepted before the
   *     trust certificate was installed, except this one
   * @param watchdog records when each request starts and ends
   */
  ConnectionHandler(
      final Connection connection,
      final SignerContext context,
      final X509Certificate[] clientChain,
      final boolean trusted,
      final Runnable closeOtherUntrustedConnections,
      final Watchdog watchdog) {
    this.connection = connection;
    this.context = context;
    this.clientChain = clientChain;
    this.trusted = trusted;
    this.closeOtherUntrustedConnections = closeOtherUntrustedConnections;
    this.watchdog = watchdog;
  }

  /** A new RSA-2048 release key; only provisioning connections need one. */
  private KeyPair newReleaseKey() {
    final KeyPairGenerator generator;
    try {
      generator = KeyPairGenerator.getInstance("RSA");
    } catch (final NoSuchAlgorithmException e) {
      throw new IllegalStateException("RSA is not available", e);
    }
    // never SecureRandom.getInstanceStrong(): /dev/random can block inside the enclave
    generator.initialize(2048, context.random());
    return generator.generateKeyPair();
  }

  /**
   * Runs until the peer closes, or until this connection must end: it is untrusted and a trust
   * certificate is installed, or it is trusted and the trust certificate does not accept its client
   * certificate. An I/O error or a frame with an impossible length ends it with an exception.
   */
  void run() throws IOException {
    if (trusted) {
      // a resumed TLS session skips the handshake's trust manager: check again, whatever the
      // session ticket settings
      final String rejection = context.trust().rejection(clientChain);
      if (rejection != null) {
        Log.warn(
            "closed a connection whose client certificate the trust certificate does not accept: "
                + rejection);
        return;
      }
    }
    try (Watchdog.Slot slot = watchdog.register()) {
      while (true) {
        final Frame request;
        try {
          request = Frames.readRequest(connection);
        } catch (final EOFException peerClosed) {
          return;
        }
        if (!trusted && context.trust().isInstalled()) {
          Log.info("closed a connection opened before the trust certificate was installed");
          return;
        }
        // the request runs until its answer is ready; writing it is not timed. handle answers
        // every exception, and an Error ends the connection, whose slot then leaves the watchdog
        slot.begin(request.kind());
        final Reply reply = handle(request.kind(), request.body());
        slot.end();
        Frames.write(connection, new Frame(request.requestId(), reply.result(), reply.body()));
      }
    } finally {
      discardKeys();
    }
  }

  private Reply handle(final int opcode, final byte[] body) {
    if (!trusted) {
      switch (opcode) {
        case Protocol.GET_PUBLIC_KEYS,
            Protocol.SIGN_BLOCK,
            Protocol.SIGN_ATTESTATION,
            Protocol.SIGN_OBJECT_ROOT -> {
          return NOT_PROVISIONED;
        }
        case Protocol.LOAD_KEYS -> {
          return UNTRUSTED_LOAD_KEYS;
        }
        default -> {}
      }
    }
    try {
      return switch (opcode) {
        case Protocol.SIGN_OBJECT_ROOT, Protocol.SIGN_BLOCK, Protocol.SIGN_ATTESTATION ->
            sign(opcode, body);
        case Protocol.STATUS -> status(body);
        case Protocol.GET_PUBLIC_KEYS -> publicKeys(body);
        case Protocol.GET_EVIDENCE -> evidence(body);
        case Protocol.UNWRAP_DEK -> unwrapDek(body);
        case Protocol.LOAD_TRUST -> loadTrust(body);
        case Protocol.LOAD_KEYS -> loadKeys(body);
        default -> Reply.refused(UNSUPPORTED, "unknown opcode 0x" + Integer.toHexString(opcode));
      };
    } catch (final UnsupportedSignTypeException e) {
      return Reply.refused(UNSUPPORTED, e.getMessage());
    } catch (final IOException malformed) {
      return Reply.refused(BAD_REQUEST, malformed.getMessage());
    } catch (final RuntimeException e) {
      Log.error(Protocol.opcodeName(opcode) + " failed", e);
      return Reply.refused(INTERNAL_ERROR, "internal error");
    }
  }

  private Reply sign(final int opcode, final byte[] body) throws IOException {
    if (!context.initialized().get()) {
      return NOT_INITIALIZED;
    }
    final SignRequest request = SignRequests.decode(opcode, body);
    final MemorySegment secret = context.keys().lookup(request.pubKey());
    if (secret == null) {
      return UNKNOWN_KEY;
    }
    final byte[] signingRoot = SignRequests.computeSigningRoot(request);
    if (!Arrays.equals(signingRoot, request.signingRoot())) {
      Log.warn(describe(request) + " refused: " + ROOT_MISMATCH_MESSAGE);
      return ROOT_MISMATCH;
    }
    return Reply.ok(Messages.encodeSignature(context.blst().sign(secret, signingRoot)));
  }

  /** The opcode, and for an object root its sign type, which names the domain. */
  private String describe(final SignRequest request) {
    final String opcode = Protocol.opcodeName(request.opcode());
    return request.payload() instanceof ObjectRoot objectRoot
        ? opcode + " " + objectRoot.type()
        : opcode;
  }

  private Reply status(final byte[] body) throws IOException {
    Messages.decodeStatusRequest(body);
    return Reply.ok(
        Messages.encodeStatus(
            context.platform(),
            Runtime.getRuntime().availableProcessors(),
            context.keys().size(),
            context.trust().isInstalled(),
            context.bootId(),
            context.version()));
  }

  private Reply publicKeys(final byte[] body) throws IOException {
    if (!context.initialized().get()) {
      return NOT_INITIALIZED;
    }
    final PublicKeysRequest request = Messages.decodePublicKeysRequest(body);
    return Reply.ok(
        Messages.encodePublicKeys(context.keys().page(request.offset(), request.limit())));
  }

  /**
   * Drops the release key and zeroes both data keys. The JDK's RSA code keeps {@code BigInteger}
   * copies of the release key's arithmetic that cannot be zeroed.
   */
  private void discardKeys() {
    pendingReleaseKey = null;
    for (final byte[] key : new byte[][] {pendingDataKey, dataKey}) {
      if (key != null) {
        Arrays.fill(key, (byte) 0);
      }
    }
    pendingDataKey = null;
    dataKey = null;
  }

  /**
   * One runs at a time across every connection, and one that arrives meanwhile is refused without
   * changing anything: a provisioning needs only one, and many at once could keep one of them
   * running past the watchdog's limit.
   */
  private Reply evidence(final byte[] body) throws IOException {
    final byte[] nonce = Messages.decodeNonce(body);
    if (!context.evidenceRunning().compareAndSet(false, true)) {
      return EVIDENCE_RUNNING;
    }
    try {
      discardKeys();
      final KeyPair keyPair = newReleaseKey();
      final EvidenceProvider provider = context.evidenceProvider();
      final byte[] releaseKey = keyPair.getPublic().getEncoded();
      final byte[] evidence;
      try {
        evidence = provider.evidence(releaseKey, context.channel().publicKeySpki(), nonce);
      } catch (final EvidenceProvider.EvidenceException e) {
        Log.warn("evidence failed: " + e.getMessage());
        return Reply.refused(Protocol.EVIDENCE_FAILED, e.getMessage());
      }
      final byte[] reply =
          Messages.encodeEvidence(new Evidence(provider.type(), releaseKey, evidence));
      pendingReleaseKey = keyPair.getPrivate();
      Log.info("evidence issued (" + evidence.length + " bytes)");
      return Reply.ok(reply);
    } finally {
      context.evidenceRunning().set(false);
    }
  }

  private Reply unwrapDek(final byte[] body) throws IOException {
    if (pendingReleaseKey == null) {
      return Reply.refused(Protocol.INVALID_STATE, "no release key: GET_EVIDENCE first");
    }
    // the release key serves exactly one attempt, whatever its outcome
    final PrivateKey key = pendingReleaseKey;
    discardKeys();
    final UnwrapDekRequest request = Messages.decodeUnwrapDekRequest(body);
    final DekUnwrapper unwrapper = context.unwrappers().get(request.format());
    if (unwrapper == null) {
      return Reply.refused(UNSUPPORTED, "unsupported blob format " + request.format());
    }
    try {
      pendingDataKey = unwrapper.unwrap(key, request.blob());
    } catch (final DekUnwrapper.UnwrapException e) {
      Log.warn("data key unwrap failed");
      return UNWRAP_FAILED;
    }
    Log.info("data key unwrapped");
    return Reply.ok(Messages.encodeUnwrapDekResponse());
  }

  private Reply loadTrust(final byte[] body) throws IOException {
    if (pendingDataKey == null) {
      return Reply.refused(Protocol.INVALID_STATE, "no data key: UNWRAP_DEK first");
    }
    // kept or zeroed, whatever the outcome, a malformed request and an Error included
    final byte[] dek = pendingDataKey;
    pendingDataKey = null;
    boolean kept = false;
    try {
      final SealedTrust sealed = Messages.decodeLoadTrustRequest(body);
      final boolean installed;
      try {
        installed = context.trust().load(sealed, dek, clientChain);
      } catch (final TrustRejectedException e) {
        Log.warn("trust certificate rejected: " + e.getMessage());
        return Reply.refused(Protocol.TRUST_REJECTED, e.getMessage());
      }
      if (installed) {
        // load checked this connection's client certificate as a handshake would: it stays open,
        // trusted. Every other connection accepted before the install ends before this answer.
        trusted = true;
        closeOtherUntrustedConnections.run();
      }
      if (dataKey != null) {
        Arrays.fill(dataKey, (byte) 0);
      }
      dataKey = dek;
      kept = true;
      return Reply.ok(Messages.encodeLoadTrustResponse());
    } finally {
      if (!kept) {
        Arrays.fill(dek, (byte) 0);
      }
    }
  }

  private Reply loadKeys(final byte[] body) throws IOException {
    if (dataKey == null) {
      return Reply.refused(Protocol.INVALID_STATE, "no data key: LOAD_TRUST first");
    }
    final List<SealedKey> entries = Messages.decodeSealedKeys(body);
    final KeyLoadCounts counts;
    try {
      counts = new KeyLoader(context.blst(), context.keys(), dataKey).load(entries);
    } catch (final KeyTable.LimitReachedException e) {
      // nothing was added, and the data key stays for another try
      Log.warn("load keys refused: the signer would hold more than " + Protocol.MAX_KEYS);
      return Reply.refused(Protocol.KEY_LIMIT_REACHED, "the signer cannot hold that many keys");
    }
    Log.info(
        "load keys: "
            + counts.loaded()
            + " loaded, "
            + counts.duplicates()
            + " duplicates, "
            + counts.rejected()
            + " rejected, "
            + context.keys().size()
            + " in total");
    // before the answer goes out: a host that sees OK must find the signer initialized
    context.initialized().set(true);
    return Reply.ok(Messages.encodeKeyLoadCounts(counts));
  }
}
