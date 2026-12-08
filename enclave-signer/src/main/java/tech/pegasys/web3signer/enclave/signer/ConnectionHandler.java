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
import java.util.Optional;

/**
 * Serves one connection on its own thread: reads a request, answers it, and reads the next.
 *
 * <p>Provisioning state belongs to the connection: {@code Idle}, {@code KeyPending} (a release key
 * from {@code GET_EVIDENCE} waits for its single unwrap) and {@code DekHeld} (the data key opens
 * {@code LOAD_KEYS} entries). In DekHeld, {@code LOAD_TRUST} checks the bundle's trust certificate
 * under the data key and installs it; {@code LOAD_KEYS} needs a {@code LOAD_TRUST} answered OK
 * under the connection's current data key. The state is discarded when the connection ends.
 *
 * <p>Authorization: until a trust certificate is installed every request is served; no keys can
 * exist yet, since {@code LOAD_KEYS} needs {@code LOAD_TRUST} first. Once one is installed, every
 * known request but {@code STATUS} needs a client certificate on the connection that the trust
 * certificate accepts, and is answered {@code UNAUTHORIZED} otherwise. The connection's certificate
 * is judged once, at its first such request after the installation.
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
  private static final String ROOT_MISMATCH_MESSAGE =
      "the signing root differs from the one the enclave computed";
  private static final Reply ROOT_MISMATCH =
      Reply.refused(Protocol.SIGNING_ROOT_MISMATCH, ROOT_MISMATCH_MESSAGE);
  private static final Reply UNAUTHORIZED =
      Reply.refused(
          Protocol.UNAUTHORIZED,
          "this request needs a client certificate that the trust certificate accepts");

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
  private final Optional<X509Certificate> clientCertificate;
  private final Watchdog watchdog;

  /** Release key of the last GET_EVIDENCE, used for at most one UNWRAP_DEK. Set in KeyPending. */
  private PrivateKey pendingKey;

  /** The data key. Non-null in DekHeld. */
  private byte[] dek;

  /** A LOAD_TRUST answered OK under the current data key. */
  private boolean trustLoaded;

  /** Whether the installed trust certificate accepts the client certificate; null until judged. */
  private Boolean authorized;

  /**
   * @param clientCertificate the certificate the client presented in the TLS handshake, if any
   * @param watchdog records when each request starts and ends
   */
  ConnectionHandler(
      final Connection connection,
      final SignerContext context,
      final Optional<X509Certificate> clientCertificate,
      final Watchdog watchdog) {
    this.connection = connection;
    this.context = context;
    this.clientCertificate = clientCertificate;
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
   * Runs until the peer closes. An I/O error or a frame with an impossible length ends it with an
   * exception.
   */
  void run() throws IOException {
    try (Watchdog.Slot slot = watchdog.register()) {
      while (true) {
        final Frame request;
        try {
          request = Frames.readRequest(connection);
        } catch (final EOFException peerClosed) {
          return;
        }
        // the request runs until its answer is ready; writing it is not timed
        final Reply reply;
        slot.begin(request.kind());
        try {
          reply = handle(request.kind(), request.body());
        } finally {
          slot.end();
        }
        Frames.write(connection, new Frame(request.requestId(), reply.result(), reply.body()));
      }
    } finally {
      discardProvisioningState();
    }
  }

  private Reply handle(final int opcode, final byte[] body) {
    if (needsAuthorization(opcode) && !isAuthorized()) {
      return UNAUTHORIZED;
    }
    try {
      return switch (opcode) {
        case Protocol.SIGN -> sign(body);
        case Protocol.SIGN_OBJECT_ROOT, Protocol.SIGN_BLOCK, Protocol.SIGN_ATTESTATION ->
            signTyped(opcode, body);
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

  /** Every known opcode but STATUS; an unknown one is answered UNSUPPORTED anyway. */
  private static boolean needsAuthorization(final int opcode) {
    return switch (opcode) {
      case Protocol.GET_PUBLIC_KEYS,
          Protocol.SIGN,
          Protocol.SIGN_BLOCK,
          Protocol.SIGN_ATTESTATION,
          Protocol.SIGN_OBJECT_ROOT,
          Protocol.GET_EVIDENCE,
          Protocol.UNWRAP_DEK,
          Protocol.LOAD_TRUST,
          Protocol.LOAD_KEYS ->
          true;
      default -> false;
    };
  }

  /**
   * Whether this connection may send a request that needs authorization: always before a trust
   * certificate is installed, afterwards when it accepts the client certificate. The first refusal
   * of the connection is logged, with its fixed reason.
   */
  private boolean isAuthorized() {
    if (!context.trust().isInstalled()) {
      return true;
    }
    if (authorized == null) {
      final String reason = context.trust().rejection(clientCertificate);
      authorized = reason == null;
      if (reason != null) {
        Log.warn("request refused: " + reason);
      }
    }
    return authorized;
  }

  private Reply sign(final byte[] body) throws IOException {
    if (!context.initialized().get()) {
      return NOT_INITIALIZED;
    }
    final Messages.SignRequest request = Messages.decodeSignRequest(body);
    final MemorySegment secret = context.keys().lookup(request.pubKey());
    if (secret == null) {
      return UNKNOWN_KEY;
    }
    return Reply.ok(Messages.encodeSignature(context.blst().sign(secret, request.signingRoot())));
  }

  private Reply signTyped(final int opcode, final byte[] body) throws IOException {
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
   * Back to Idle: drops the pending release key and zeroes the data key array. The JDK's RSA code
   * keeps {@code BigInteger} copies of the release key's arithmetic that cannot be zeroed.
   */
  private void discardProvisioningState() {
    pendingKey = null;
    trustLoaded = false;
    if (dek != null) {
      Arrays.fill(dek, (byte) 0);
      dek = null;
    }
  }

  private Reply evidence(final byte[] body) throws IOException {
    final byte[] nonce = Messages.decodeNonce(body);
    discardProvisioningState();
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
    pendingKey = keyPair.getPrivate();
    Log.info("evidence issued (" + evidence.length + " bytes)");
    return Reply.ok(reply);
  }

  private Reply unwrapDek(final byte[] body) throws IOException {
    if (pendingKey == null) {
      return Reply.refused(Protocol.INVALID_STATE, "no release key: GET_EVIDENCE first");
    }
    // the release key serves exactly one attempt, whatever its outcome
    final PrivateKey key = pendingKey;
    discardProvisioningState();
    final UnwrapDekRequest request = Messages.decodeUnwrapDekRequest(body);
    final DekUnwrapper unwrapper = context.unwrappers().get(request.format());
    if (unwrapper == null) {
      return Reply.refused(UNSUPPORTED, "unsupported blob format " + request.format());
    }
    try {
      dek = unwrapper.unwrap(key, request.blob());
    } catch (final DekUnwrapper.UnwrapException e) {
      Log.warn("data key unwrap failed");
      return UNWRAP_FAILED;
    }
    Log.info("data key unwrapped");
    return Reply.ok(Messages.encodeUnwrapDekResponse());
  }

  private Reply loadTrust(final byte[] body) throws IOException {
    if (dek == null) {
      return Reply.refused(Protocol.INVALID_STATE, "no data key: UNWRAP_DEK first");
    }
    final SealedTrust sealed = Messages.decodeLoadTrustRequest(body);
    try {
      context.trust().load(sealed, dek);
    } catch (final TrustRejectedException e) {
      Log.warn("trust certificate rejected: " + e.getMessage());
      return Reply.refused(Protocol.TRUST_REJECTED, e.getMessage());
    }
    trustLoaded = true;
    return Reply.ok(Messages.encodeLoadTrustResponse());
  }

  private Reply loadKeys(final byte[] body) throws IOException {
    if (dek == null) {
      return Reply.refused(Protocol.INVALID_STATE, "no data key: UNWRAP_DEK first");
    }
    if (!trustLoaded) {
      return Reply.refused(Protocol.INVALID_STATE, "no trust certificate: LOAD_TRUST first");
    }
    final List<SealedKey> entries = Messages.decodeSealedKeys(body);
    final KeyLoadCounts counts;
    try {
      counts = new KeyLoader(context.blst(), context.keys(), dek).load(entries);
    } catch (final KeyTable.LimitReachedException e) {
      // nothing was added; the connection stays in DekHeld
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
