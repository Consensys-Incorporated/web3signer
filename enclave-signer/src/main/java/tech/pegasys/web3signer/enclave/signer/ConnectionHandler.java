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
import tech.pegasys.web3signer.enclave.protocol.Messages.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.Messages.UnwrapDekRequest;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.signer.aws.DekUnwrapper;
import tech.pegasys.web3signer.enclave.signer.keys.Blst;
import tech.pegasys.web3signer.enclave.signer.keys.KeyLoader;
import tech.pegasys.web3signer.enclave.transport.Connection;

import java.io.EOFException;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;

/**
 * Serves one connection on its own thread: reads a request, answers it, and reads the next.
 *
 * <p>Each handler returns the reply and {@link #run} writes it, so a request is answered once its
 * work is done. A body that does not decode is an {@link IOException} from the codec, which {@link
 * #handle} turns into BAD_REQUEST.
 *
 * <p>Provisioning state belongs to the connection: {@code Idle}, {@code KeyPending} (a release key
 * from {@code GET_EVIDENCE} waits for its single unwrap) and {@code DekHeld} (the data key opens
 * {@code LOAD_KEYS} entries). It is discarded when the connection ends.
 *
 * <p>Error messages go to the host. They are fixed text or come from the codec, never from anything
 * that depends on secret data, and every unwrap failure gets the same one.
 */
final class ConnectionHandler {
  private static final Reply UNKNOWN_KEY =
      Reply.refused(RESOURCE_UNAVAILABLE, "the enclave does not hold this key");
  private static final Reply UNWRAP_FAILED =
      Reply.refused(Protocol.UNWRAP_FAILED, "the release blob did not open");
  private static final Reply NOT_INITIALIZED =
      Reply.refused(Protocol.NOT_INITIALIZED, "no LOAD_KEYS answered OK since the start");

  /** Shared by all connections: SecureRandom is thread-safe. */
  private static final SecureRandom RANDOM = new SecureRandom();

  /** The result and body of a response. */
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
  private final Blst.Scratch scratch;
  private final KeyPairGenerator releaseKeyGenerator;

  /** Release key of the last GET_EVIDENCE, used for at most one UNWRAP_DEK. Set in KeyPending. */
  private PrivateKey pendingKey;

  /** The data key. Non-null in DekHeld. */
  private byte[] dek;

  ConnectionHandler(final Connection connection, final SignerContext context, final Arena arena) {
    this.connection = connection;
    this.context = context;
    this.scratch = new Blst.Scratch(arena);
    try {
      releaseKeyGenerator = KeyPairGenerator.getInstance("RSA");
    } catch (final NoSuchAlgorithmException e) {
      throw new IllegalStateException("RSA is not available", e);
    }
    // never SecureRandom.getInstanceStrong(): /dev/random can block inside the enclave
    releaseKeyGenerator.initialize(2048, RANDOM);
  }

  /**
   * Runs until the peer closes. An I/O error or a frame with an impossible length ends it with an
   * exception.
   */
  void run() throws IOException {
    try {
      while (true) {
        final Frame request;
        try {
          request = Frames.readRequest(connection);
        } catch (final EOFException peerClosed) {
          return;
        }
        final Reply reply = handle(request.kind(), request.body());
        Frames.write(connection, new Frame(request.requestId(), reply.result(), reply.body()));
      }
    } finally {
      discardProvisioningState();
    }
  }

  private Reply handle(final int opcode, final byte[] body) {
    try {
      return switch (opcode) {
        case Protocol.SIGN -> sign(body);
        case Protocol.STATUS -> status(body);
        case Protocol.GET_PUBLIC_KEYS -> publicKeys(body);
        case Protocol.GET_EVIDENCE -> evidence(body);
        case Protocol.UNWRAP_DEK -> unwrapDek(body);
        case Protocol.LOAD_KEYS -> loadKeys(body);
        default -> Reply.refused(UNSUPPORTED, "unknown opcode 0x" + Integer.toHexString(opcode));
      };
    } catch (final IOException malformed) {
      return Reply.refused(BAD_REQUEST, malformed.getMessage());
    } catch (final RuntimeException e) {
      Log.error("request failed", e);
      return Reply.refused(INTERNAL_ERROR, "internal error");
    }
  }

  private Reply sign(final byte[] body) throws IOException {
    if (!context.initialized().get()) {
      return NOT_INITIALIZED;
    }
    final SignRequest request = Messages.decodeSignRequest(body);
    final MemorySegment secret = context.keys().lookup(request.pubKey());
    if (secret == null) {
      return UNKNOWN_KEY;
    }
    return Reply.ok(
        Messages.encodeSignature(context.blst().sign(scratch, secret, request.signingRoot())));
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
    if (dek != null) {
      Arrays.fill(dek, (byte) 0);
      dek = null;
    }
  }

  private Reply evidence(final byte[] body) throws IOException {
    final byte[] nonce = Messages.decodeNonce(body);
    discardProvisioningState();
    final KeyPair keyPair = releaseKeyGenerator.generateKeyPair();
    final EvidenceProvider provider = context.evidenceProvider();
    final byte[] releaseKey = keyPair.getPublic().getEncoded();
    final byte[] evidence;
    try {
      evidence = provider.evidence(releaseKey, nonce);
    } catch (final EvidenceProvider.EvidenceException e) {
      Log.warn("evidence failed: " + e.getMessage());
      return Reply.refused(Protocol.EVIDENCE_FAILED, e.getMessage());
    }
    pendingKey = keyPair.getPrivate();
    Log.info("evidence issued (" + evidence.length + " bytes)");
    return Reply.ok(Messages.encodeEvidence(new Evidence(provider.type(), releaseKey, evidence)));
  }

  private Reply unwrapDek(final byte[] body) throws IOException {
    if (pendingKey == null) {
      return Reply.refused(Protocol.INVALID_STATE, "no release key: GET_EVIDENCE first");
    }
    // the release key serves exactly one attempt, whatever its outcome
    final PrivateKey key = pendingKey;
    discardProvisioningState();
    final UnwrapDekRequest request = Messages.decodeUnwrapDekRequest(body);
    if (request.format() != Protocol.BLOB_FORMAT_CMS) {
      return Reply.refused(UNSUPPORTED, "unsupported blob format " + request.format());
    }
    try {
      dek = DekUnwrapper.unwrap(key, request.blob());
    } catch (final DekUnwrapper.UnwrapException e) {
      Log.warn("data key unwrap failed");
      return UNWRAP_FAILED;
    }
    Log.info("data key unwrapped");
    return Reply.ok(Messages.encodeUnwrapDekResponse());
  }

  private Reply loadKeys(final byte[] body) throws IOException {
    if (dek == null) {
      return Reply.refused(Protocol.INVALID_STATE, "no data key: UNWRAP_DEK first");
    }
    final List<SealedKey> entries = Messages.decodeSealedKeys(body);
    final KeyLoadCounts counts;
    try {
      counts = new KeyLoader(context.blst(), scratch, context.keys(), dek).load(entries);
    } catch (final KeyLoader.LimitReachedException e) {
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
